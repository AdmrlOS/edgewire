package session

import (
	"context"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/sessionpolicy"
	"testing"
	"time"
)

type reviewPausedAuthority struct {
	sessionpolicy.Authority
	committed chan struct{}
	resume    chan struct{}
}

func (p *reviewPausedAuthority) Accept(s sessionpolicy.Credential, now time.Time) (sessionpolicy.Snapshot, sessionpolicy.Change, []string, error) {
	g, k, r, e := p.Authority.Accept(s, now)
	if e == nil && g.Rev == 2 {
		close(p.committed)
		<-p.resume
	}
	return g, k, r, e
}
func TestReviewConcurrentRenewMustNotRollbackSnapshot(t *testing.T) {
	var paused *reviewPausedAuthority
	p := mustPair(t, pairOpts{cliMod: func(c *Config) {
		paused = &reviewPausedAuthority{Authority: c.Policy, committed: make(chan struct{}), resume: make(chan struct{})}
		c.Policy = paused
	}})
	sign := func(rev uint64, targets []string) grant.SignedGrant {
		g := *p.env.Grant
		g.Rev = rev
		g.Targets = targets
		g.EXP += int64(rev)
		s, e := p.env.Issuer.Sign(&g)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	a := sign(2, []string{"echo", "tcp2", "udp"})
	b := sign(3, []string{"echo"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.cli.RenewGrant(ctx, a) }()
	select {
	case <-paused.committed:
	case <-ctx.Done():
		t.Fatal("first accept not reached")
	}
	waitCtx, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	e := p.cli.RenewGrant(waitCtx, b)
	stop()
	close(paused.resume)
	if e == nil {
		t.Error("concurrent renewal bypassed the pending transaction")
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	if e = p.cli.RenewGrant(ctx, b); e != nil {
		t.Fatal(e)
	}
	t.Logf("client snapshot=%d adapter=%d device=%d grants removed target udp=%v", p.cli.snapshot().Rev, grant.CurrentGrant(paused.Authority).Rev, p.dev.snapshot().Rev, p.cli.granted("udp"))
	if p.cli.snapshot().Rev != 3 || p.cli.granted("udp") {
		t.Fatal("stale concurrent commit rolled engine snapshot back after accepted shrink")
	}
}
