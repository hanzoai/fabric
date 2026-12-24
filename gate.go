package fabric

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	gateFirstDelay = 100 * time.Millisecond
	gateMaxDelay   = 5 * time.Second
)

// gate spaces out the dials to one service while the controller does not
// answer. One caller tries, the others wait for its result, and the pause
// after each failure doubles up to gateMaxDelay. The first dial the controller
// answers lets everyone through. The controller therefore sees one caller per
// process and service, however many are waiting. A gate starts shut, so the
// first dial of a process goes alone too.
type gate struct {
	mu      sync.Mutex
	open    bool
	delay   time.Duration
	next    time.Time     // no try before this
	last    error         // the last failure
	changed chan struct{} // closed when any of the above changes
}

var gates sync.Map // service name -> *gate

func gateFor(service string) *gate {
	if g, ok := gates.Load(service); ok {
		return g.(*gate)
	}
	g, _ := gates.LoadOrStore(service, &gate{changed: make(chan struct{})})
	return g.(*gate)
}

// enter returns nil when the caller may dial, or an error when ctx ends first.
// The caller then reports the outcome to leave.
func (g *gate) enter(ctx context.Context) error {
	for {
		g.mu.Lock()
		if g.open {
			g.mu.Unlock()
			return nil
		}
		wait := time.Until(g.next)
		if wait <= 0 {
			// This caller tries. If it hangs, another may try after gateMaxDelay.
			g.next = time.Now().Add(gateMaxDelay)
			g.mu.Unlock()
			return nil
		}
		changed, last := g.changed, g.last
		g.mu.Unlock()

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(fmt.Errorf("fabric: waiting for the controller: %w", ctx.Err()), last)
		case <-changed:
		case <-timer.C:
		}
		timer.Stop()
	}
}

func (g *gate) leave(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case controllerFailed(err):
		g.open, g.last = false, err
		if wait := time.Until(g.next); wait > 0 && wait <= g.delay {
			return // one of many that failed together; the pause already runs
		}
		g.delay = min(max(2*g.delay, gateFirstDelay), gateMaxDelay)
		// Up to a quarter less, so that several processes do not try together.
		g.next = time.Now().Add(g.delay - rand.N(g.delay/4))
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		if g.open {
			return
		}
		g.next = time.Time{} // the caller left without an answer; the next one tries
	default:
		if g.open {
			return
		}
		g.open, g.delay, g.last = true, 0, nil
	}
	close(g.changed)
	g.changed = make(chan struct{})
}

// errNoIdentity is a missing setting, not a controller that fails to answer.
var errNoIdentity = errors.New("requires IAM identity (IAM_CLIENT_ID, IAM_CLIENT_SECRET)")

// contextError marks a failure to open or sign in to the fabric.
type contextError struct{ error }

func (e contextError) Unwrap() error { return e.error }

// controllerFailed reports whether err means that the controller could not be
// reached or could not serve the request, so that another try soon would only
// add to its load. A dial the controller did answer is not one of them.
func controllerFailed(err error) bool {
	if err == nil || errors.Is(err, errNoIdentity) {
		return false
	}
	var opening contextError
	var transport *url.Error
	var status interface{ Code() int }
	switch {
	case errors.As(err, &opening), errors.As(err, &transport):
		return true
	case errors.As(err, &status):
		return status.Code() >= 500 || status.Code() == 429 || status.Code() == 401
	}
	// The SDK reports a failed sign-in as text only.
	return strings.HasPrefix(err.Error(), "failed to dial: ")
}
