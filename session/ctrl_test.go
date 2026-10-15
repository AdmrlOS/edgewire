package session

import (
	"context"
	"testing"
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
	var l ctrlLimiter
	now := time.Unix(1000, 0)
	ok := 0
	for i := 0; i < 500; i++ {
		if l.allow(now) {
			ok++
		}
	}
	if ok != maxCtrlPerSec {
		t.Fatalf("allowed %d in one window, want %d", ok, maxCtrlPerSec)
	}
	if !l.allow(now.Add(time.Second)) {
		t.Fatal("next window refused")
	}
}

// A flood of pings is partly dropped, and the session survives it.
func TestControlFloodIsDropped(t *testing.T) {
	p := mustPair(t, pairOpts{})
	for i := 0; i < 1000; i++ {
		if err := p.cli.writeCtrl(Msg{T: MsgPing, Seq: uint64(1000 + i)}); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for p.dev.ctrlDropped.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("nothing dropped from a 1000-message flood")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := p.dev.ctrlDropped.Load(); got < 800 {
		t.Fatalf("only %d of 1000 dropped", got)
	}
	time.Sleep(1100 * time.Millisecond) // new window
	ctx, cancel := ctxTimeout(5 * time.Second)
	defer cancel()
	if _, err := p.cli.Ping(ctx); err != nil {
		t.Fatalf("session unusable after flood: %v", err)
	}
}

func ctxTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}
