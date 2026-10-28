package session

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRenewContextCancelsBlockedControlFrame(t *testing.T) {
	p := mustPair(t, pairOpts{})
	g := *p.env.Grant
	g.Rev++
	g.EXP++
	sg, err := p.env.Issuer.Sign(&g)
	if err != nil {
		t.Fatal(err)
	}
	c := p.cli
	s := c.sched
	blocker := &schedEntry{w: 4, bulk: true, credit: 2048, inWrite: 1, reg: true, last: time.Now()}
	s.mu.Lock()
	s.set = map[*schedEntry]struct{}{blocker: {}, &c.ctrlEnt: {}}
	c.ctrlEnt.reg = true
	c.ctrlEnt.credit = 8
	s.slow.Store(true)
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- c.RenewGrant(ctx, sg) }()
	select {
	case err := <-result:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("renew error=%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("renew cancellation waited for control write deadline")
	}
	if err := c.writeCtrlWithin(Msg{T: MsgPong}, time.Second); err == nil {
		t.Fatal("cancelled frame was reusable")
	}
}
