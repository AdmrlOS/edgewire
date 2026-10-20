package session

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

type deadlineBlackholePath struct {
	path.PathConn
	blackhole *atomic.Bool
}

func (p *deadlineBlackholePath) WriteTo(b []byte, a net.Addr) (int, error) {
	if p.blackhole.Load() {
		return len(b), nil
	}
	return p.PathConn.WriteTo(b, a)
}

// A deterministic loss-induced congestion stall demonstrates why the residue
// contract is in frames, not milliseconds, and catches a stale library backlog.
func TestDeadlineCongestionResidueBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var drop atomic.Bool
		p := mustPair(t, pairOpts{paths: func(tb testing.TB) (path.PathConn, path.PathConn) {
			a, b := testkit.MemPair(tb)
			return &deadlineBlackholePath{a, &drop}, &deadlineBlackholePath{b, &drop}
		}})
		ctx := context.Background()
		accepted := make(chan Flow, 1)
		go func() {
			r, err := p.dev.AcceptFlow(ctx)
			if err != nil {
				return
			}
			f, err := r.Accept()
			if err == nil {
				accepted <- f
			}
		}()
		f, err := p.cli.OpenFlow(ctx, "udp", WithDeadline(50*time.Millisecond, "datagram", 4096))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		g := <-accepted
		defer g.Close()
		drop.Store(true)
		for i := 0; i < 1000; i++ {
			if err := f.Send(make([]byte, 256)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Microsecond * 100)
		}
		time.Sleep(time.Second)
		before := p.cli.dgSent.Load()
		drop.Store(false)
		time.Sleep(2 * time.Second)
		after := p.cli.dgSent.Load()
		if after > before+1 {
			t.Fatalf("expired library backlog submitted %d datagrams after D; only one blocked Add allowed", after-before)
		}
		received := len(g.(*flow).in)
		if received > 33 {
			t.Fatalf("late deliveries=%d exceed 32 queued + 1 blocked Add", received)
		}
		t.Logf("late deliveries after >1 s stall=%d, late Add completions=%d", received, after-before)
	})
}
