package session

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// L9: a peer that is not reading the control stream must not delay a
// revocation beyond the notice bound.
func TestRevokeNotDelayedByStalledControlWriter(t *testing.T) {
	p := mustPair(t, pairOpts{})
	ev := make(chan Event, 16)
	go func() {
		for e := range p.cli.Events() {
			ev <- e
		}
		close(ev)
	}()
	p.dev.wmu.Lock() // simulates a control write stuck on a stalled peer
	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- p.dev.Revoke("access removed") }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Revoke blocked behind the control-stream writer")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Revoke took %v", d)
	}
	p.dev.wmu.Unlock()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case e, ok := <-ev:
			if !ok {
				t.Fatal("client closed without a Revoked event")
			}
			if e.Type == EventRevoked {
				return
			}
		case <-timeout:
			t.Fatal("client never saw the revocation")
		}
	}
}

func TestCtrlLimiterWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var l ctrlLimiter
		for window := 0; window < 3; window++ {
			for i := 0; i < 1000; i++ {
				if got, want := l.allow(time.Now()), i < maxCtrlPerSec; got != want {
					t.Fatalf("window %d message %d: allowed=%v, want %v", window, i+1, got, want)
				}
			}
			// A near-boundary message must not refill an exhausted window.
			time.Sleep(time.Second - time.Nanosecond)
			if l.allow(time.Now()) {
				t.Fatalf("window %d refilled before one second", window)
			}
			time.Sleep(time.Nanosecond)
		}
	})
}

// The exact security bound is tested above with controlled time. Real QUIC
// delivery can span arbitrarily many limiter windows under build/race load;
// this test checks that the entire flood is processed and the session survives.
func TestControlFloodIsDropped(t *testing.T) {
	p := mustPair(t, pairOpts{})
	const messages = 1000
	// Use unsolicited pongs with registered waiters as a test-only processed
	// counter: each frame either closes its waiter or increments ctrlDropped.
	// Unlike a ping flood, this needs no replies that a second limiter could
	// drop. All sends still go through the real control-stream scheduler.
	p.dev.fmu.Lock()
	for i := 0; i < messages; i++ {
		p.dev.pings[uint64(1000+i)] = make(chan struct{})
	}
	p.dev.fmu.Unlock()
	for i := 0; i < messages; i++ {
		if err := p.cli.writeCtrl(Msg{T: MsgPong, Seq: uint64(1000 + i)}); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		p.dev.fmu.Lock()
		accepted := messages - len(p.dev.pings)
		p.dev.fmu.Unlock()
		dropped := p.dev.ctrlDropped.Load()
		if uint64(accepted)+dropped == messages {
			// No lower bound on dropped belongs here: elapsed real time is
			// uncontrolled. TestCtrlLimiterWindow requires exactly 900 drops
			// per 1000 frames in each controlled one-second window.
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("flood incomplete: accepted=%d dropped=%d, want total %d", accepted, dropped, messages)
		}
		time.Sleep(time.Millisecond)
	}
	// Only now do we know the receiver has reached the end of the flood.
	// Allow both endpoints' exhausted windows to expire before probing.
	time.Sleep(time.Second)
	ctx, cancel := ctxTimeout(5 * time.Second)
	defer cancel()
	if _, err := p.cli.Ping(ctx); err != nil {
		t.Fatalf("session unusable after flood: %v", err)
	}
}

func ctxTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}
