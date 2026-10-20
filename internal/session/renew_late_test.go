package session

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
)

func TestRenewCancelledInFlightDrainsLateVerdict(t *testing.T) {
	var paused *reviewPausedAuthority
	p := mustPair(t, pairOpts{devMod: func(c *Config) {
		paused = &reviewPausedAuthority{Authority: c.Policy, committed: make(chan struct{}), resume: make(chan struct{})}
		c.Policy = paused
	}})
	released := false
	defer func() {
		if !released {
			close(paused.resume)
		}
	}()
	sign := func(rev uint64, targets []string) grant.SignedGrant {
		g := *p.env.Grant
		g.Rev = rev
		g.Targets = targets
		g.EXP += int64(rev)
		s, err := p.env.Issuer.Sign(&g)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.cli.RenewGrant(ctx, sign(2, []string{"echo", "tcp2", "udp"})) }()
	select {
	case <-paused.committed:
	case <-time.After(5 * time.Second):
		t.Fatal("device did not commit")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("inflight cancellation blocked")
	}
	if p.cli.snapshot().Rev != 1 {
		t.Fatal("cancelled transaction committed locally")
	}
	waitCtx, stop := context.WithTimeout(context.Background(), 50*time.Millisecond)
	err := p.cli.RenewGrant(waitCtx, sign(3, []string{"echo"}))
	stop()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("outstanding verdict was not awaited: %v", err)
	}
	close(paused.resume)
	released = true
	ctx, stop = context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if err := p.cli.RenewGrant(ctx, sign(3, []string{"echo"})); err != nil {
		t.Fatal(err)
	}
	if p.cli.snapshot().Rev != 3 || p.dev.snapshot().Rev != 3 || p.cli.granted("udp") {
		t.Fatal("late verdict accepted for wrong successor")
	}
}

func TestRenewCloseUnblocksQueuedTransaction(t *testing.T) {
	var paused *reviewPausedAuthority
	p := mustPair(t, pairOpts{cliMod: func(c *Config) {
		paused = &reviewPausedAuthority{Authority: c.Policy, committed: make(chan struct{}), resume: make(chan struct{})}
		c.Policy = paused
	}})
	g := *p.env.Grant
	g.Rev = 2
	g.EXP++
	sg, err := p.env.Issuer.Sign(&g)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- p.cli.RenewGrant(context.Background(), sg) }()
	select {
	case <-paused.committed:
	case <-time.After(5 * time.Second):
		t.Fatal("client did not commit")
	}
	defer close(paused.resume)
	queued := make(chan error, 1)
	go func() { queued <- p.cli.RenewGrant(context.Background(), sg) }()
	closed := make(chan struct{})
	go func() { _ = p.cli.Close(OK, "test"); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close waits for renewal lock")
	}
	select {
	case err := <-queued:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("queued renewal ignored Close")
	}
}
