// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package fabric provides the canonical shared Hanzo Zero Trust (hanzozt)
// fabric dialer for Hanzo Go services. Every internal service dial (*.zt,
// zt://<service>, <proto>+zt://<service>) reuses one lazily opened,
// IAM-authenticated zt.Context per process with OIDC stateless sessions,
// bounded invalid-session recovery, and dual-trust (public + PQ) root CAs.
package fabric

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	neturl "net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-openapi/runtime"
	"github.com/go-openapi/strfmt"
	"github.com/hanzozt/edge-api/rest_util"
	apis "github.com/hanzozt/sdk-golang/edge-apis"
	sdkzt "github.com/hanzozt/sdk-golang/zt"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

// Suffix marks a hostname as a Hanzo Zero Trust fabric service name rather
// than a public or cluster DNS name (e.g. "mpc.zt", "k3s.acme.zt").
const Suffix = ".zt"

// MeshInternalSNI is the shared CN/SAN on Hanzo's internal Pure-PQ ML-DSA-65
// mesh certificate bundle (Secret/hanzo-pq-zap-tls).
const MeshInternalSNI = "hanzo-pq-zap.internal"

// DefaultControllerURL is the canonical Hanzo Zero Trust controller endpoint.
const DefaultControllerURL = "https://zt-api.hanzo.ai"

// DefaultIAMURL is the canonical Hanzo IAM base URL when IAM_URL is unset.
const DefaultIAMURL = "https://hanzo.id"

// DefaultTimeout bounds HTTPClient requests when timeout <= 0.
const DefaultTimeout = 30 * time.Second

// defaultDialTimeout bounds a dial whose context has no deadline. It is the
// SDK's own default.
const defaultDialTimeout = 5 * time.Second

// IsHost reports whether host addresses the Hanzo Zero Trust namespace.
func IsHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return len(h) > len(Suffix) && strings.HasSuffix(h, Suffix) && !strings.Contains(h, ":")
}

// MeshServerName selects the TLS SNI/verification hostname for a dial target
// authenticated with clientCert. Logical hanzozt service names (e.g. "s3",
// "egress", "mpc.zt") and cross-namespace cluster services sharing the internal
// hanzo-pq-zap.internal ML-DSA-65 mesh cert verify against MeshInternalSNI when
// clientCert itself carries that CN, leaving test and external certs untouched.
func MeshServerName(dialHost string, clientCert tls.Certificate) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dialHost), "."))
	if h == "" {
		return ""
	}
	isCrossNamespaceSvc := (strings.HasSuffix(h, ".svc.cluster.local") || strings.HasSuffix(h, ".svc")) &&
		!strings.HasSuffix(h, ".hanzo.svc.cluster.local") &&
		!strings.HasSuffix(h, ".hanzo.svc")
	isMeshLogical := IsHost(h) || !strings.Contains(h, ".")
	if (isCrossNamespaceSvc || isMeshLogical) && len(clientCert.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(clientCert.Certificate[0]); err == nil && leaf.Subject.CommonName == MeshInternalSNI {
			return MeshInternalSNI
		}
	}
	return dialHost
}

func hasZTScheme(scheme string) bool {
	s := strings.ToLower(strings.TrimSpace(scheme))
	if s == "" {
		return false
	}
	if s == "zt" {
		return true
	}
	for _, tok := range strings.Split(s, "+") {
		if tok == "zt" {
			return true
		}
	}
	return false
}

func stripZTScheme(scheme string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(scheme)), "+")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" && p != "zt" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "+")
}

// ServiceName extracts the logical hanzozt service name from an endpoint or host.
func ServiceName(endpoint string) (string, bool) {
	s := strings.TrimSpace(endpoint)
	if s == "" {
		return "", false
	}
	explicitZT := false
	if idx := strings.Index(s, "://"); idx >= 0 {
		explicitZT = hasZTScheme(s[:idx])
		s = s[idx+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		s = s[at+1:]
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if s == "" {
		return "", false
	}
	if strings.HasSuffix(s, Suffix) {
		name := strings.TrimSuffix(s, Suffix)
		if name == "" {
			return "", false
		}
		return name, true
	}
	if explicitZT {
		return s, true
	}
	return "", false
}

// NormalizeURL rewrites any ZT endpoint into a standard driver-parseable URL
// or host:port with canonical "<svc>.zt" host and optional defaultScheme /
// defaultPort. Credentials, path, and query parameters are preserved verbatim.
func NormalizeURL(raw, defaultScheme, defaultPort string) (normalized, service string, isZT bool) {
	trimmed := strings.TrimSpace(raw)
	svc, ok := ServiceName(trimmed)
	if !ok {
		return raw, "", false
	}
	host := svc + Suffix

	if !strings.Contains(trimmed, "://") {
		_, port, err := net.SplitHostPort(trimmed)
		if err != nil {
			port = defaultPort
		}
		if port == "" {
			port = defaultPort
		}
		h := host
		if port != "" {
			h = net.JoinHostPort(host, port)
		}
		if defaultScheme != "" {
			return defaultScheme + "://" + h, svc, true
		}
		return h, svc, true
	}

	u, err := neturl.Parse(trimmed)
	if err != nil {
		return raw, "", false
	}
	port := u.Port()
	if port == "" {
		port = defaultPort
	}
	if defaultScheme == "" && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == "" {
		if port != "" {
			return net.JoinHostPort(host, port), svc, true
		}
		return host, svc, true
	}
	scheme := stripZTScheme(u.Scheme)
	if scheme == "" {
		scheme = defaultScheme
	}
	if scheme != "" {
		u.Scheme = scheme
	}
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else {
		u.Host = host
	}
	return u.String(), svc, true
}

// ParseLogicalService parses a bare logical service label (e.g. "mpc", "enso",
// "sql-ha") with no scheme, port, slash, or dot.
func ParseLogicalService(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || len(s) > 63 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isDash := c == '-' && i > 0 && i < len(s)-1
		if !isLower && !isDigit && !isDash {
			return "", false
		}
	}
	return s, true
}

var (
	hooksMu             sync.RWMutex
	tokenSourceProvider func() oauth2.TokenSource
	transportCloner     func() *http.Transport
)

// SetTokenSourceProvider overrides how openDefaultContext obtains an IAM
// oauth2.TokenSource (e.g. hanzoai/cloud registers sdk/iam.Machine). When unset,
// fabric uses IAM_CLIENT_ID / IAM_CLIENT_SECRET / IAM_URL client_credentials
// directly with scope "openid".
func SetTokenSourceProvider(fn func() oauth2.TokenSource) {
	hooksMu.Lock()
	tokenSourceProvider = fn
	hooksMu.Unlock()
}

// SetDefaultTransportClone overrides how HTTPTransport(nil) obtains its base
// *http.Transport (e.g. hanzoai/cloud registers sdk/egress.CloneTransport).
func SetDefaultTransportClone(fn func() *http.Transport) {
	hooksMu.Lock()
	transportCloner = fn
	hooksMu.Unlock()
}

// DefaultTokenSource builds a standalone Hanzo IAM OAuth2 client_credentials
// TokenSource from IAM_CLIENT_ID, IAM_CLIENT_SECRET, and IAM_TOKEN_URL / IAM_URL
// (default https://hanzo.id/v1/iam/oauth/token) with scope "openid" and the
// dual-trust SystemCertPool. Returns nil when client credentials are unset.
func DefaultTokenSource(roots *x509.CertPool) oauth2.TokenSource {
	id := strings.TrimSpace(os.Getenv("IAM_CLIENT_ID"))
	secret := strings.TrimSpace(os.Getenv("IAM_CLIENT_SECRET"))
	if id == "" || secret == "" {
		return nil
	}
	tokenURL := strings.TrimSpace(os.Getenv("IAM_TOKEN_URL"))
	if tokenURL == "" {
		base := strings.TrimRight(strings.TrimSpace(os.Getenv("IAM_URL")), "/")
		if base == "" {
			base = strings.TrimRight(strings.TrimSpace(os.Getenv("IAM_ISSUER")), "/")
		}
		if base == "" {
			base = DefaultIAMURL
		}
		tokenURL = base + "/v1/iam/oauth/token"
	}
	httpClient := &http.Client{
		Timeout: DefaultTimeout,
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSClientConfig:     NewPQTLSConfig(roots),
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        16,
			IdleConnTimeout:     60 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
		},
	}
	cc := &clientcredentials.Config{
		ClientID:     id,
		ClientSecret: secret,
		TokenURL:     tokenURL,
		Scopes:       []string{"openid"},
		AuthStyle:    oauth2.AuthStyleInParams,
	}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, httpClient)
	return cc.TokenSource(ctx)
}

// An opening is shared across services. Closing done publishes both fields.
type opening struct {
	done chan struct{}
	ztx  sdkzt.Context
	err  error
}

var state struct {
	sync.Mutex
	ztx     sdkzt.Context
	pending *opening
	openFn  func() (sdkzt.Context, error)
}

// A reset wakes all waiters. A late connection belongs to the old opener
// and must never replace a newer identity.
func cancelOpeningLocked() {
	if p := state.pending; p != nil {
		state.pending = nil
		p.err = context.Canceled
		close(p.done)
	}
}

// SetOpenerForTest overrides the default context opener for unit tests and
// returns a restore function.
func SetOpenerForTest(fn func() (sdkzt.Context, error)) func() {
	state.Lock()
	prevZtx := state.ztx
	prevOpen := state.openFn
	cancelOpeningLocked()
	state.ztx = nil
	state.openFn = fn
	state.Unlock()
	gates.Clear()
	return func() {
		state.Lock()
		cancelOpeningLocked()
		state.ztx = prevZtx
		state.openFn = prevOpen
		state.Unlock()
		gates.Clear()
	}
}

// Reset closes and clears the cached process-wide fabric context, if any.
func Reset() {
	state.Lock()
	cancelOpeningLocked()
	stale := state.ztx
	state.ztx = nil
	state.Unlock()
	if stale != nil {
		stale.Close()
	}
}

func openDefaultContext() (sdkzt.Context, error) {
	roots, err := SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("read the system roots: %w", err)
	}
	hooksMu.RLock()
	provider := tokenSourceProvider
	hooksMu.RUnlock()

	var src oauth2.TokenSource
	if provider != nil {
		src = provider()
	} else {
		src = DefaultTokenSource(roots)
	}
	if src == nil {
		return nil, fmt.Errorf("dialing a %s service %w", Suffix, errNoIdentity)
	}
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("ZT_CONTROLLER_URL")), "/")
	if base == "" {
		base = DefaultControllerURL
	}
	return Open(base, src, roots)
}

// Context returns the process's authenticated fabric context, opening and
// authenticating it lazily on first use. A failed open or Authenticate() closes
// the context and is NOT cached, so pre-boot calls or transient controller
// outages never poison the singleton.
func Context() (sdkzt.Context, error) {
	return fabricContext(context.Background())
}

func fabricContext(ctx context.Context) (sdkzt.Context, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	state.Lock()
	if ztx := state.ztx; ztx != nil {
		state.Unlock()
		return ztx, nil
	}
	p := state.pending
	if p == nil {
		p = &opening{done: make(chan struct{})}
		state.pending = p
		go p.open(state.openFn)
	}
	state.Unlock()

	// Discovery and Authenticate use the SDK's own timeouts. A short request
	// can leave without cancelling the other callers' shared sign-in.
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultTimeout)
		defer cancel()
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return p.ztx, p.err
	}
}

func (p *opening) open(opener func() (sdkzt.Context, error)) {
	if opener == nil {
		opener = openDefaultContext
	}
	ztx, err := opener()
	if err == nil {
		select {
		case <-p.done: // Reset during discovery.
			ztx.Close()
			return
		default:
		}
		if authErr := ztx.Authenticate(); authErr != nil {
			err = fmt.Errorf("authenticate fabric session: %w", authErr)
		}
	}
	if err != nil && ztx != nil {
		ztx.Close()
		ztx = nil
	}

	state.Lock()
	if state.pending != p {
		state.Unlock()
		if ztx != nil {
			ztx.Close()
		}
		return
	}
	state.ztx, state.pending = ztx, nil
	p.ztx, p.err = ztx, err
	close(p.done)
	state.Unlock()
}

func resetContext(failed sdkzt.Context) {
	if failed == nil {
		return
	}
	state.Lock()
	var stale sdkzt.Context
	if state.ztx == failed {
		state.ztx = nil
		stale = failed
	}
	state.Unlock()
	if stale != nil {
		stale.Close()
	}
}

// IsInvalidSessionErr reports whether a fabric dial error indicates a stale,
// revoked, or unauthenticated controller/edge session that warrants resetting
// the cached fabric context and retrying once.
func IsInvalidSessionErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "invalid session") ||
		strings.Contains(msg, "invalid_session") ||
		strings.Contains(msg, "invalid api session") ||
		strings.Contains(msg, "session expired") ||
		strings.Contains(msg, "session not found") ||
		strings.Contains(msg, "no apisession") ||
		strings.Contains(msg, "not authenticated") ||
		strings.Contains(msg, "unauthorized")
}

// Open builds a fabric context on the controller at base that logs in by
// ext-jwt with tokens from src. roots verify the controller; the CAs it
// publishes at /.well-known/est/cacerts join them to verify its edge routers.
func Open(base string, src oauth2.TokenSource, roots *x509.CertPool) (sdkzt.Context, error) {
	if roots == nil {
		var err error
		roots, err = SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("read the system roots: %w", err)
		}
	}
	cas, err := rest_util.GetControllerWellKnownCasWithTlsConfig(base, NewPQTLSConfig(roots))
	if err != nil {
		return nil, fmt.Errorf("read the fabric CAs from %s: %w", base, err)
	}
	pool := roots.Clone()
	for _, ca := range cas {
		pool.AddCert(ca)
	}
	cred := &bearer{src: src}
	cred.CaPool = pool
	ztx, err := sdkzt.NewContext(&sdkzt.Config{ZtAPI: base + "/edge/client/v1", Credentials: cred})
	if err != nil {
		return nil, fmt.Errorf("open the fabric context: %w", err)
	}
	ctrl := ztx.(*sdkzt.ContextImpl).CtrlClt
	// Wait for controller version discovery before Authenticate(). When the
	// controller advertises edge-oidc (zt >= 1.7), keep OIDC mode enabled so
	// service sessions are stateless signed JWTs (z_leg=false).
	ctrl.SetUseOidc(ctrl.API.ControllerSupportsOidc())
	// Enforce strict PQ TLS 1.3 on the controller transport after initial
	// version discovery completes (avoiding data races with NewContext's async
	// version probe) and drop any pre-existing idle connections.
	if ctrl.TlsAwareTransport != nil {
		var tlsCfg *tls.Config
		if prev := ctrl.TlsAwareTransport.GetTlsClientConfig(); prev != nil {
			tlsCfg = EnforcePQTLS(prev.Clone())
		} else {
			tlsCfg = NewPQTLSConfig(pool)
		}
		if tlsCfg.RootCAs == nil {
			tlsCfg.RootCAs = pool
		}
		ctrl.TlsAwareTransport.SetTlsClientConfig(tlsCfg)
		ctrl.TlsAwareTransport.CloseIdleConnections()
	}
	return ztx, nil
}

type bearer struct {
	apis.JwtCredentials
	src oauth2.TokenSource
}

func (b *bearer) AuthenticateRequest(r runtime.ClientRequest, reg strfmt.Registry) error {
	t, err := b.src.Token()
	if err != nil {
		return fmt.Errorf("mint the IAM token: %w", err)
	}
	if err := b.BaseCredentials.AuthenticateRequest(r, reg); err != nil {
		return err
	}
	return r.SetHeaderParam("Authorization", "Bearer "+t.AccessToken)
}

func dialWithContext(ctx context.Context, ztx sdkzt.Context, name string, appData []byte) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	timeout := defaultDialTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if timeout = time.Until(deadline); timeout <= 0 {
			return nil, context.DeadlineExceeded
		}
	}
	// Each dial has its own flow control.
	flowControl := true
	return ztx.DialWithOptions(name, &sdkzt.DialOptions{
		ConnectTimeout: timeout,
		SdkFlowControl: &flowControl,
		AppData:        appData,
	})
}

var errServiceAddress = errors.New("fabric: invalid service address")

// Reject malformed host:port pairs before deciding whether to use DNS.
// SplitHostPort also accepts bracketed hostnames containing extra colons.
func serviceAddress(addr string) (host, port string, err error) {
	addr = strings.TrimSpace(addr)
	if !strings.ContainsAny(addr, ":[]") {
		return addr, "", nil
	}
	host, port, err = net.SplitHostPort(addr)
	if err != nil {
		if ip, parseErr := netip.ParseAddr(addr); parseErr == nil && ip.Is6() {
			return addr, "", nil
		}
		return "", "", errServiceAddress
	}
	if port == "" {
		return "", "", errServiceAddress
	}
	if strings.Contains(host, ":") {
		if _, err := netip.ParseAddr(host); err != nil {
			return "", "", errServiceAddress
		}
	}
	return host, port, nil
}

// DialContext dials a hanzozt service (e.g. "mpc", "s3.zt:18901") over
// the fabric, honoring ctx deadlines. If the dial fails with an invalid/expired
// session error, it resets the stale singleton context (only if unchanged),
// re-authenticates, and retries once. While the controller does not answer,
// the dials to a service take turns; see gate.
func DialContext(ctx context.Context, service string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host, port, err := serviceAddress(service)
	if err != nil || strings.Contains(host, ":") {
		return nil, errServiceAddress
	}
	name := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(host), "."), Suffix)
	if name == "" {
		return nil, fmt.Errorf("fabric: empty service name")
	}
	// ForwardPort hosts read a decimal string. Keep synthetic :0 and
	// portless dials on the service default, sharing one gate per name.
	var appData []byte
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return nil, errServiceAddress
		}
		if n != 0 {
			appData = fmt.Appendf(nil, `{"dst_port":"%d"}`, n)
		}
	}
	waiting := ctx
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		waiting, cancel = context.WithTimeout(ctx, defaultDialTimeout)
		defer cancel()
	}
	g := gateFor(name)
	for {
		if err := g.enter(waiting); err != nil {
			return nil, err
		}
		conn, err := dialUntil(waiting, name, appData)
		g.leave(err)
		if !controllerFailed(err) || waiting.Err() != nil {
			return conn, err
		}
	}
}

// The SDK can refresh a session and retry the route after ConnectTimeout.
// Keep the same budget across those operations and close late connections.
// An unbuffered handoff gives exactly one side ownership of the connection.
func dialUntil(ctx context.Context, name string, appData []byte) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	done := make(chan result)
	go func() {
		conn, err := dialOnce(ctx, name, appData)
		select {
		case done <- result{conn, err}:
		case <-ctx.Done():
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-done:
		if err := ctx.Err(); err != nil {
			if r.conn != nil {
				_ = r.conn.Close()
			}
			return nil, err
		}
		return r.conn, r.err
	}
}

func dialOnce(ctx context.Context, name string, appData []byte) (net.Conn, error) {
	ztx, err := dialSession(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := dialWithContext(ctx, ztx, name, appData)
	if err == nil || ctx.Err() != nil || !IsInvalidSessionErr(err) {
		return conn, err
	}
	resetContext(ztx)
	fresh, err := dialSession(ctx)
	if err != nil {
		return nil, err
	}
	return dialWithContext(ctx, fresh, name, appData)
}

func dialSession(ctx context.Context) (sdkzt.Context, error) {
	ztx, err := fabricContext(ctx)
	if err != nil && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
		return nil, contextError{err}
	}
	return ztx, err
}

// DialAddr dials a "<service>.zt[:port]" address over the fabric using a
// net.Dialer.DialContext-compatible signature.
func DialAddr(ctx context.Context, _ string, addr string) (net.Conn, error) {
	return DialContext(ctx, addr)
}

// HTTPClient returns a timed-out *http.Client using the ZT-aware transport.
func HTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: HTTPTransport(nil),
	}
}

func cloneDefaultTransport() *http.Transport {
	hooksMu.RLock()
	cloner := transportCloner
	hooksMu.RUnlock()
	if cloner != nil {
		if tr := cloner(); tr != nil {
			return tr
		}
	}
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
		return dt.Clone()
	}
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:       NewPQTLSConfig(nil),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

// HTTPTransport returns an *http.Transport cloned from base (or the default
// transport) whose DialContext routes *.zt and zt://<service> over the OpenZiti
// fabric while all non-ZT hosts continue dialing through base. Its TLS client
// config always enforces strict PQ-only TLS 1.3.
func HTTPTransport(base *http.Transport) *http.Transport {
	var tr *http.Transport
	if base != nil {
		tr = base.Clone()
	} else {
		tr = cloneDefaultTransport()
	}
	tr.TLSClientConfig = EnforcePQTLS(tr.TLSClientConfig)
	fallback := tr.DialContext
	if fallback == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		fallback = d.DialContext
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := serviceAddress(addr)
		if err != nil {
			return nil, err
		}
		if IsHost(host) {
			return DialContext(ctx, addr)
		}
		return fallback(ctx, network, addr)
	}
	tr.RegisterProtocol("zt", ztHTTPRoundTripper{tr: tr})
	return tr
}

type ztHTTPRoundTripper struct {
	tr *http.Transport
}

func (z ztHTTPRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	u := *req.URL
	u.Scheme = "http"
	if !IsHost(u.Hostname()) && u.Hostname() != "" {
		if port := u.Port(); port != "" {
			u.Host = net.JoinHostPort(u.Hostname()+Suffix, port)
		} else {
			u.Host = u.Hostname() + Suffix
		}
	}
	clone.URL = &u
	if clone.Host == "" {
		clone.Host = u.Host
	}
	return z.tr.RoundTrip(clone)
}
