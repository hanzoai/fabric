package fabric

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	sdkzt "github.com/hanzozt/sdk-golang/zt"
)

// unreachable is what a dial returns when the controller resets the request
// for a session.
var unreachable = fmt.Errorf("unable to dial service 'ingress' (%w)",
	&url.Error{Op: "Post", URL: "https://controller/edge/client/v1/sessions", Err: errors.New("EOF")})

type status int

func (s status) Error() string { return fmt.Sprintf("status %d", int(s)) }
func (s status) Code() int     { return int(s) }

func TestControllerFailed(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{unreachable, true},
		{fmt.Errorf("unable to dial service 'a' (%w)", status(503)), true},
		{fmt.Errorf("unable to dial service 'a' (%w)", status(429)), true},
		{fmt.Errorf("unable to dial service 'a' (%w)", status(401)), true},
		{fmt.Errorf("unable to dial service 'a' (%w)", status(404)), false},
		{errors.New("failed to dial: no controller reachable"), true},
		{contextError{errors.New("read the fabric CAs")}, true},
		{contextError{fmt.Errorf("dialing a .zt service %w", errNoIdentity)}, false},
		{errors.New("service 'a' not found"), false},
		{errors.New("unable to dial service 'a' (dial failed: service a has no terminators)"), false},
		{context.Canceled, false},
	} {
		if got := controllerFailed(tc.err); got != tc.want {
			t.Errorf("controllerFailed(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// Two hundred visitors arrive every second while the controller is away for
// 30 seconds. The controller must see a few dials, not thousands, and every
// visitor still waiting when it comes back must get through at once.
func TestDialsTakeTurnsWhileTheControllerIsAway(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		back := start.Add(30 * time.Second)
		var dials, good, bad atomic.Int32
		var late atomic.Int64
		ztx := &fakeZTX{onDial: func() error {
			if time.Now().Before(back) {
				dials.Add(1)
				time.Sleep(20 * time.Millisecond)
				return unreachable
			}
			return nil
		}}
		t.Cleanup(SetOpenerForTest(func() (sdkzt.Context, error) { return ztx, nil }))

		var wg sync.WaitGroup
		for range 40 * 200 {
			time.Sleep(5 * time.Millisecond)
			arrived := time.Now()
			wg.Go(func() {
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				conn, err := DialContext(ctx, "ingress")
				if err != nil {
					bad.Add(1)
					if arrived.Add(15 * time.Second).After(back.Add(gateMaxDelay)) {
						t.Errorf("arrived after %v, failed: %v", arrived.Sub(start), err)
					}
					return
				}
				good.Add(1)
				_ = conn.Close()
				if d := time.Since(back); arrived.Before(back) && int64(d) > late.Load() {
					late.Store(int64(d))
				}
			})
		}
		wg.Wait()
		if n := dials.Load(); n > 30 {
			t.Errorf("the controller got %d dials in 30 s, want at most 30", n)
		}
		if d := time.Duration(late.Load()); d > gateMaxDelay {
			t.Errorf("the last waiting visitor got through %v after the controller came back", d)
		}
		t.Logf("dials while away %d, visitors served %d, given up %d", dials.Load(), good.Load(), bad.Load())
	})
}

func TestADialWithoutADeadlineGivesUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ztx := &fakeZTX{dialErr: unreachable}
		t.Cleanup(SetOpenerForTest(func() (sdkzt.Context, error) { return ztx, nil }))
		start := time.Now()
		if _, err := DialContext(context.Background(), "a"); !errors.Is(err, unreachable) {
			t.Fatalf("got %v", err)
		}
		if d := time.Since(start); d != defaultDialTimeout {
			t.Fatalf("gave up after %v, want %v", d, defaultDialTimeout)
		}
	})
}

func TestAnsweredFailuresDoNotShutTheGate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ztx := &fakeZTX{dialErr: errors.New("unable to dial service 'a' (dial failed: service a has no terminators)")}
		t.Cleanup(SetOpenerForTest(func() (sdkzt.Context, error) { return ztx, nil }))
		start := time.Now()
		for range 100 {
			if _, err := DialContext(t.Context(), "a"); err == nil {
				t.Fatal("dialed a service without terminators")
			}
		}
		if d := time.Since(start); d > 0 {
			t.Fatalf("100 answered failures took %v, want no waiting", d)
		}
	})
}

func TestOneServiceDoesNotHoldUpAnother(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := gateFor("a")
		t.Cleanup(func() { gates.Clear() })
		if err := g.enter(t.Context()); err != nil {
			t.Fatal(err)
		}
		g.leave(unreachable)
		start := time.Now()
		if err := gateFor("b").enter(t.Context()); err != nil || time.Since(start) > 0 {
			t.Fatalf("entered b after %v: %v", time.Since(start), err)
		}
	})
}

func TestATryThatHangsDoesNotBlockTheNext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &gate{changed: make(chan struct{})}
		if err := g.enter(t.Context()); err != nil { // never leaves
			t.Fatal(err)
		}
		start := time.Now()
		if err := g.enter(t.Context()); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d != gateMaxDelay {
			t.Fatalf("the next try came after %v, want %v", d, gateMaxDelay)
		}
	})
}

func TestAVisitorWhoLeavesPassesTheTurnOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &gate{changed: make(chan struct{})}
		if err := g.enter(t.Context()); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		go func() {
			time.Sleep(time.Second)
			g.leave(context.Canceled)
		}()
		if err := g.enter(t.Context()); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d != time.Second {
			t.Fatalf("the next try came after %v, want 1s", d)
		}
	})
}

func TestAWaitingDialNamesTheLastFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &gate{changed: make(chan struct{})}
		for range 8 {
			if err := g.enter(t.Context()); err != nil {
				t.Fatal(err)
			}
			g.leave(unreachable)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		err := g.enter(ctx)
		if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, unreachable) {
			t.Fatalf("got %v", err)
		}
	})
}
