// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package fabric

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	sdkzt "github.com/hanzozt/sdk-golang/zt"
	"github.com/hanzozt/sdk-golang/zt/edge"
)

func TestServiceName(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"zt://mpc", "mpc", true},
		{"zt://mpc.zt", "mpc", true},
		{"zt://s3", "s3", true},
		{"zt://egress", "egress", true},
		{"zt://user:pass@pubsub", "pubsub", true},
		{"zt://datastore?username=hanzo", "datastore", true},
		{"tls://user:pass@pubsub.zt:4222", "pubsub", true},
		{"postgres://user:pass@sql.zt:5435/cloud?sslmode=require", "sql", true},
		{"zt+postgres://user:pass@sql/cloud?sslmode=require", "sql", true},
		{"postgres+zt://user:pass@sql/cloud", "sql", true},
		{"kv://user:pass@kv.zt:6381", "kv", true},
		{"kv+zt://user:pass@kv", "kv", true},
		{"kvs+zt://user:pass@kv", "kv", true},
		{"tcp://datastore.zt:9010?username=hanzo", "datastore", true},
		{"sql://sql-zap.zt:9655", "sql-zap", true},
		{"http://visor.zt:19000", "visor", true},
		{"http://kai.zt:8087", "kai", true},
		{"zap+pq+zt://mpc", "mpc", true},
		{"zap+purepq+zt://s3", "s3", true},
		{"zap+zt://mpc", "mpc", true},
		{"zap+pq://mpc.zt", "mpc", true},
		{"zap+pq://mpc.zt:9801", "mpc", true},
		{"zap+pq://s3.zt:18901", "s3", true},
		{"zap+pq://egress.zt:9653", "egress", true},
		{"https://k3s.acme.zt:6443", "k3s.acme", true},
		{"mpc.zt", "mpc", true},
		{"mpc.zt:9801", "mpc", true},
		{"s3-http.zt:9005", "s3-http", true},
		{"zap+pq://mpc-api-svc.hanzo-mpc.svc.cluster.local:9801", "", false},
		{"postgres://user:pass@sql-ha.hanzo.svc.cluster.local:5435/cloud", "", false},
		{"http://mpc:9800", "", false},
		{"mpc", "", false},
		{"", "", false},
		{".zt", "", false},
		{"zt://", "", false},
	}
	for _, tc := range cases {
		got, ok := ServiceName(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("ServiceName(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestNormalizeURL(t *testing.T) {
	cases := []struct {
		raw       string
		defScheme string
		defPort   string
		wantNorm  string
		wantSvc   string
		wantIsZT  bool
	}{
		{
			raw:       "postgres://u:p@sql.zt:5435/cloud?sslmode=require",
			defScheme: "postgres",
			defPort:   "5435",
			wantNorm:  "postgres://u:p@sql.zt:5435/cloud?sslmode=require",
			wantSvc:   "sql",
			wantIsZT:  true,
		},
		{
			raw:       "zt+postgres://u:p@sql/cloud?sslmode=require",
			defScheme: "postgres",
			defPort:   "5435",
			wantNorm:  "postgres://u:p@sql.zt:5435/cloud?sslmode=require",
			wantSvc:   "sql",
			wantIsZT:  true,
		},
		{
			raw:       "zt://u:p@sql/cloud?sslmode=require",
			defScheme: "postgres",
			defPort:   "5435",
			wantNorm:  "postgres://u:p@sql.zt:5435/cloud?sslmode=require",
			wantSvc:   "sql",
			wantIsZT:  true,
		},
		{
			raw:       "zt://u:p@kv",
			defScheme: "kv",
			defPort:   "6381",
			wantNorm:  "kv://u:p@kv.zt:6381",
			wantSvc:   "kv",
			wantIsZT:  true,
		},
		{
			raw:       "kvs+zt://u:p@kv",
			defScheme: "kv",
			defPort:   "6381",
			wantNorm:  "kvs://u:p@kv.zt:6381",
			wantSvc:   "kv",
			wantIsZT:  true,
		},
		{
			raw:       "zt://datastore?username=hanzo",
			defScheme: "tcp",
			defPort:   "9010",
			wantNorm:  "tcp://datastore.zt:9010?username=hanzo",
			wantSvc:   "datastore",
			wantIsZT:  true,
		},
		{
			raw:       "zt://datastore",
			defScheme: "",
			defPort:   "9010",
			wantNorm:  "datastore.zt:9010",
			wantSvc:   "datastore",
			wantIsZT:  true,
		},
		{
			raw:       "datastore.zt",
			defScheme: "",
			defPort:   "9010",
			wantNorm:  "datastore.zt:9010",
			wantSvc:   "datastore",
			wantIsZT:  true,
		},
		{
			raw:       "postgres://u:p@127.0.0.1:5432/cloud?sslmode=disable",
			defScheme: "postgres",
			defPort:   "5435",
			wantNorm:  "postgres://u:p@127.0.0.1:5432/cloud?sslmode=disable",
			wantSvc:   "",
			wantIsZT:  false,
		},
	}
	for _, tc := range cases {
		norm, svc, isZT := NormalizeURL(tc.raw, tc.defScheme, tc.defPort)
		if isZT != tc.wantIsZT || svc != tc.wantSvc || norm != tc.wantNorm {
			t.Errorf("NormalizeURL(%q, %q, %q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.raw, tc.defScheme, tc.defPort, norm, svc, isZT, tc.wantNorm, tc.wantSvc, tc.wantIsZT)
		}
	}
}

func TestParseLogicalService(t *testing.T) {
	for _, v := range []string{"mpc", "enso", "zen", "s3", "sql-ha", "kv", "datastore", "pubsub"} {
		if got, ok := ParseLogicalService(v); !ok || got != v {
			t.Errorf("ParseLogicalService(%q) = (%q, %v), want (%q, true)", v, got, ok, v)
		}
	}
	for _, v := range []string{"", "mpc.zt", "mpc:9801", "http://mpc", "-mpc", "mpc-", "mpc.hanzo.svc.cluster.local", "a/b"} {
		if got, ok := ParseLogicalService(v); ok {
			t.Errorf("ParseLogicalService(%q) = (%q, true), want false", v, got)
		}
	}
}

type wrapRoundTripper struct{ base http.RoundTripper }

func (w wrapRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return w.base.RoundTrip(r)
}

func TestHTTPTransportHandlesWrappedDefaultTransport(t *testing.T) {
	prev := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = prev })

	http.DefaultTransport = wrapRoundTripper{base: prev}
	if tr := HTTPTransport(nil); tr == nil || tr.DialContext == nil {
		t.Fatalf("HTTPTransport(nil) returned invalid transport with wrapped http.DefaultTransport: %#v", tr)
	}

	http.DefaultTransport = (*http.Transport)(nil)
	if tr := HTTPTransport(nil); tr == nil || tr.DialContext == nil {
		t.Fatalf("HTTPTransport(nil) returned invalid transport with typed-nil http.DefaultTransport: %#v", tr)
	}
}

func TestDefaultTokenSource_ClientCredentialsWithOpenIDScope(t *testing.T) {
	var gotScope, gotClientID, gotSecret string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotScope = r.Form.Get("scope")
		gotClientID = r.Form.Get("client_id")
		gotSecret = r.Form.Get("client_secret")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-pq-test",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	defer srv.Close()

	t.Setenv("IAM_CLIENT_ID", "hanzo-ingress")
	t.Setenv("IAM_CLIENT_SECRET", "sec-123")
	t.Setenv("IAM_URL", srv.URL)
	t.Setenv("IAM_TOKEN_URL", "")

	src := DefaultTokenSource(nil)
	if src == nil {
		t.Fatal("DefaultTokenSource returned nil with credentials configured")
	}
	tok, err := src.Token()
	if err != nil {
		t.Fatalf("Token(): %v", err)
	}
	if tok.AccessToken != "tok-pq-test" {
		t.Fatalf("AccessToken = %q, want tok-pq-test", tok.AccessToken)
	}
	if gotClientID != "hanzo-ingress" || gotSecret != "sec-123" || gotScope != "openid" {
		t.Fatalf("form = (id=%q secret=%q scope=%q), want (hanzo-ingress, sec-123, openid)", gotClientID, gotSecret, gotScope)
	}
}

type fakeEdgeConn struct {
	edge.Conn
	nc net.Conn
}

func (f fakeEdgeConn) Close() error { return f.nc.Close() }

func newFakeEdgeConn() edge.Conn {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return fakeEdgeConn{nc: c1}
}

type fakeZTX struct {
	sdkzt.Context
	id         int
	authErr    error
	dialErr    error
	onDial     func() error
	conn       edge.Conn
	authCalls  atomic.Int32
	dialCalls  atomic.Int32
	closeCalls atomic.Int32
	options    atomic.Pointer[sdkzt.DialOptions]
	service    atomic.Value
}

func (f *fakeZTX) Authenticate() error {
	f.authCalls.Add(1)
	return f.authErr
}

func (f *fakeZTX) Dial(string) (edge.Conn, error) {
	f.dialCalls.Add(1)
	if f.onDial != nil {
		if err := f.onDial(); err != nil {
			return nil, err
		}
	}
	if f.dialErr != nil {
		return nil, f.dialErr
	}
	if f.conn != nil {
		return f.conn, nil
	}
	return newFakeEdgeConn(), nil
}

func (f *fakeZTX) DialWithOptions(serviceName string, options *sdkzt.DialOptions) (edge.Conn, error) {
	f.service.Store(serviceName)
	f.options.Store(options)
	return f.Dial(serviceName)
}

func (f *fakeZTX) Close() {
	f.closeCalls.Add(1)
}

func TestDialDestinationPort(t *testing.T) {
	ztx := &fakeZTX{}
	t.Cleanup(SetOpenerForTest(func() (sdkzt.Context, error) { return ztx, nil }))
	fallback := errors.New("outside the fabric")
	tr := HTTPTransport(&http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, fallback
	}})
	for _, tc := range []struct {
		dial func(context.Context, string, string) (net.Conn, error)
		addr string
		want string
	}{
		{DialAddr, "egress", ""},
		{DialAddr, "egress.zt:0", ""},
		{DialAddr, "egress.zt:9653", `{"dst_port":"9653"}`},
		{tr.DialContext, "EGRESS.zt:09801", `{"dst_port":"9801"}`},
		{tr.DialContext, "[egress.zt]:65535", `{"dst_port":"65535"}`},
	} {
		conn, err := tc.dial(t.Context(), "tcp", tc.addr)
		if err != nil {
			t.Fatalf("%s: %v", tc.addr, err)
		}
		_ = conn.Close()
		if name, data := ztx.service.Load(), ztx.options.Load().AppData; name != "egress" || string(data) != tc.want {
			t.Fatalf("%s: service %v, app data %q, want egress and %q", tc.addr, name, data, tc.want)
		}
	}

	_, bus := PreparePubSubURL("tls://pubsub.zt:4222", nil)
	if bus == nil {
		t.Fatal("missing fabric PubSub dialer")
	}
	calls := ztx.dialCalls.Load()
	for _, addr := range []string{
		"egress.zt:", "egress.zt:tcp", "egress.zt:-1", "egress.zt:65536", "egress.zt:1:2",
		"[egress.zt]:1:2", "[egress.zt:1", "egress.zt]:1", "[egress.zt:1]:2", "[egress.zt]:abc",
	} {
		_, rawErr := DialAddr(t.Context(), "tcp", addr)
		_, httpErr := tr.DialContext(t.Context(), "tcp", addr)
		// An invalid network makes accidental direct dialing fail without I/O.
		_, busErr := bus.Dial("invalid-network", addr)
		if !errors.Is(rawErr, errServiceAddress) || !errors.Is(httpErr, errServiceAddress) || !errors.Is(busErr, errServiceAddress) {
			t.Fatalf("malformed %q: raw %v, HTTP %v, PubSub %v", addr, rawErr, httpErr, busErr)
		}
	}
	for _, addr := range []string{"example.org:443", "::1", "[2001:db8::1]:443", "[fe80::1%vpn.zt]:4222"} {
		if _, err := tr.DialContext(t.Context(), "tcp", addr); !errors.Is(err, fallback) {
			t.Fatalf("non-fabric %q missed original transport: %v", addr, err)
		}
		var unknown net.UnknownNetworkError
		if _, err := bus.Dial("invalid-network", addr); !errors.As(err, &unknown) {
			t.Fatalf("non-fabric %q missed PubSub fallback: %v", addr, err)
		}
	}
	if ztx.dialCalls.Load() != calls {
		t.Fatal("invalid or direct address reached fabric")
	}
}

func TestDialUsesFlowControl(t *testing.T) {
	limited, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for name, tc := range map[string]struct {
		ctx      context.Context
		min, max time.Duration
	}{
		"with a deadline":    {limited, 50 * time.Second, time.Minute},
		"without a deadline": {context.Background(), 5 * time.Second, 5 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			ztx := &fakeZTX{}
			conn, err := dialWithContext(tc.ctx, ztx, "ingress", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			got := ztx.options.Load()
			if got == nil || got.SdkFlowControl == nil || !*got.SdkFlowControl {
				t.Fatalf("dialed without flow control: %+v", got)
			}
			if got.ConnectTimeout < tc.min || got.ConnectTimeout > tc.max {
				t.Fatalf("connect timeout %v, want %v to %v", got.ConnectTimeout, tc.min, tc.max)
			}
		})
	}
}

func TestDialDeadlineIncludesSharedLogin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ztx := &fakeZTX{}
		var opens atomic.Int32
		t.Cleanup(SetOpenerForTest(func() (sdkzt.Context, error) {
			opens.Add(1)
			time.Sleep(2 * time.Second)
			return ztx, nil
		}))

		start := time.Now()
		short, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		result := make(chan error, 1)
		go func() {
			_, err := DialContext(short, "ingress")
			result <- err
		}()
		synctest.Wait()
		go func() {
			conn, err := DialContext(t.Context(), "s3")
			if err == nil {
				_ = conn.Close()
			}
			result <- err
		}()
		if err := <-result; !errors.Is(err, context.DeadlineExceeded) || controllerFailed(err) || time.Since(start) != time.Second {
			t.Fatalf("short dial returned %v after %v", err, time.Since(start))
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		if opens.Load() != 1 || ztx.authCalls.Load() != 1 || ztx.dialCalls.Load() != 1 {
			t.Fatalf("opens=%d auth=%d dials=%d", opens.Load(), ztx.authCalls.Load(), ztx.dialCalls.Load())
		}
		if got := ztx.options.Load().ConnectTimeout; got != defaultDialTimeout-2*time.Second {
			t.Fatalf("connect budget after login = %v", got)
		}
	})
}

func TestResetDuringLogin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old, fresh := &fakeZTX{}, &fakeZTX{}
		var opens atomic.Int32
		t.Cleanup(SetOpenerForTest(func() (sdkzt.Context, error) {
			if opens.Add(1) == 1 {
				time.Sleep(time.Second)
				return old, nil
			}
			return fresh, nil
		}))

		start := time.Now()
		result := make(chan error, 1)
		go func() {
			_, err := DialContext(t.Context(), "ingress")
			result <- err
		}()
		synctest.Wait()
		Reset()
		if err := <-result; !errors.Is(err, context.Canceled) || time.Since(start) != 0 {
			t.Fatalf("reset returned %v after %v", err, time.Since(start))
		}
		if got, err := Context(); got != fresh || err != nil {
			t.Fatalf("new context = %p, %v", got, err)
		}
		time.Sleep(2 * time.Second)
		if got, err := Context(); got != fresh || err != nil || old.closeCalls.Load() != 1 || old.authCalls.Load() != 0 || old.dialCalls.Load() != 0 {
			t.Fatalf("late login retained or used: got %p, err=%v closes=%d dials=%d", got, err, old.closeCalls.Load(), old.dialCalls.Load())
		}
	})
}

type countedConn struct {
	edge.Conn
	closes atomic.Int32
}

func (c *countedConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

func TestLateDialClosesConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		late := &countedConn{Conn: newFakeEdgeConn()}
		ztx := &fakeZTX{conn: late, onDial: func() error {
			time.Sleep(2 * time.Second)
			return nil
		}}
		t.Cleanup(SetOpenerForTest(func() (sdkzt.Context, error) { return ztx, nil }))
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		conn, err := DialContext(ctx, "ingress")
		if conn != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second {
			t.Fatalf("dial returned %v, %v after %v", conn, err, time.Since(start))
		}
		time.Sleep(2 * time.Second)
		if n := late.closes.Load(); n != 1 {
			t.Fatalf("late connection closed %d times", n)
		}
	})
}

func TestExpiredDialDoesNotReopen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		stale := &fakeZTX{onDial: func() error {
			cancel()
			return errors.New("invalid session")
		}}
		t.Cleanup(SetOpenerForTest(func() (sdkzt.Context, error) { return stale, nil }))
		if _, err := DialContext(ctx, "ingress"); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		synctest.Wait()
		if stale.authCalls.Load() != 1 || stale.closeCalls.Load() != 0 {
			t.Fatalf("sign-ins=%d closes=%d", stale.authCalls.Load(), stale.closeCalls.Load())
		}
	})
}

func TestIsInvalidSessionErr(t *testing.T) {
	for _, msg := range []string{
		"failed to dial service pubsub: invalid session",
		"API error: INVALID_SESSION",
		"controller returned UNAUTHORIZED (401)",
		"previous apiSession expired: session expired",
		"not authenticated to controller",
		"no apiSession available",
		"session not found",
	} {
		if !IsInvalidSessionErr(errors.New(msg)) {
			t.Errorf("IsInvalidSessionErr(%q) = false, want true", msg)
		}
	}
	for _, msg := range []string{
		"connection refused",
		"i/o timeout",
		"service not found",
	} {
		if IsInvalidSessionErr(errors.New(msg)) {
			t.Errorf("IsInvalidSessionErr(%q) = true, want false", msg)
		}
	}
}

func TestContextAuthenticateFailureDoesNotCacheBrokenSingleton(t *testing.T) {
	preBoot := &fakeZTX{id: 1, authErr: errors.New("mint the IAM token: connection refused")}
	ready := &fakeZTX{id: 2}

	var opens atomic.Int32
	t.Cleanup(SetOpenerForTest(func() (sdkzt.Context, error) {
		if opens.Add(1) == 1 {
			return preBoot, nil
		}
		return ready, nil
	}))

	if _, err := Context(); err == nil {
		t.Fatal("expected pre-boot Context() to fail when Authenticate() fails")
	}
	if preBoot.closeCalls.Load() != 1 {
		t.Fatalf("failed pre-boot context closeCalls = %d, want 1", preBoot.closeCalls.Load())
	}

	conn, err := DialContext(context.Background(), "s3.zt")
	if err != nil {
		t.Fatalf("post-boot DialContext failed: %v", err)
	}
	_ = conn.Close()
	if ready.authCalls.Load() != 1 || ready.dialCalls.Load() != 1 {
		t.Fatalf("ready context authCalls=%d dialCalls=%d, want 1, 1", ready.authCalls.Load(), ready.dialCalls.Load())
	}
}

func TestDialContextRecoversFromInvalidSessionOnce(t *testing.T) {
	stale := &fakeZTX{id: 1, dialErr: errors.New("unable to dial service 'pubsub': invalid session")}
	fresh := &fakeZTX{id: 2}

	var opens atomic.Int32
	t.Cleanup(SetOpenerForTest(func() (sdkzt.Context, error) {
		if opens.Add(1) == 1 {
			return stale, nil
		}
		return fresh, nil
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := DialContext(ctx, "pubsub.zt:4222")
	if err != nil {
		t.Fatalf("DialContext did not recover from invalid session: %v", err)
	}
	_ = conn.Close()
	for _, ztx := range []*fakeZTX{stale, fresh} {
		if ztx.service.Load() != "pubsub" || string(ztx.options.Load().AppData) != `{"dst_port":"4222"}` {
			t.Fatalf("session %d lost the pubsub target", ztx.id)
		}
	}

	if opens.Load() != 2 || stale.closeCalls.Load() != 1 || fresh.authCalls.Load() != 1 || fresh.dialCalls.Load() != 1 {
		t.Fatalf("opens=%d staleClose=%d freshAuth=%d freshDial=%d",
			opens.Load(), stale.closeCalls.Load(), fresh.authCalls.Load(), fresh.dialCalls.Load())
	}
}

func TestDialContextPersistentInvalidSessionBoundedToOneRetry(t *testing.T) {
	var opens atomic.Int32
	var dials atomic.Int32
	var ctxs []*fakeZTX
	var mu sync.Mutex
	t.Cleanup(SetOpenerForTest(func() (sdkzt.Context, error) {
		f := &fakeZTX{
			id:      int(opens.Add(1)),
			dialErr: errors.New("UNAUTHORIZED: invalid session"),
		}
		mu.Lock()
		ctxs = append(ctxs, f)
		mu.Unlock()
		return f, nil
	}))

	if _, err := DialContext(context.Background(), "s3"); err == nil {
		t.Fatal("expected persistent invalid session to fail after 1 retry")
	}
	if opens.Load() != 2 {
		t.Fatalf("opens = %d, want 2", opens.Load())
	}
	for _, c := range ctxs {
		dials.Add(c.dialCalls.Load())
	}
	if dials.Load() != 2 {
		t.Fatalf("total dial attempts = %d, want 2", dials.Load())
	}
}

func TestDialContextConcurrentInvalidSessionRecoveryRaceFree(t *testing.T) {
	stale := &fakeZTX{id: 1, dialErr: errors.New("invalid session")}
	fresh := &fakeZTX{id: 2}

	var opens atomic.Int32
	t.Cleanup(SetOpenerForTest(func() (sdkzt.Context, error) {
		if opens.Add(1) == 1 {
			return stale, nil
		}
		return fresh, nil
	}))

	if _, err := Context(); err != nil {
		t.Fatalf("seed Context(): %v", err)
	}

	const workers = 32
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := DialContext(context.Background(), "pubsub.zt")
			if err != nil {
				errs <- err
				return
			}
			_ = conn.Close()
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("concurrent DialContext failed: %v", err)
	}
	if stale.closeCalls.Load() != 1 {
		t.Fatalf("stale context closed %d times, want 1", stale.closeCalls.Load())
	}
	if opens.Load() != 2 {
		t.Fatalf("opens = %d, want 2", opens.Load())
	}
}
