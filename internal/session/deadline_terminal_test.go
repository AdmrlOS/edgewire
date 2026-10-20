package session

import (
	"context"
	"fmt"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"math/rand/v2"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestDeadlineTerminalAccounting(t *testing.T) {
	c := &Conn{}
	d := &deadlineFlow{f: &flow{c: c}}
	rng := rand.New(rand.NewPCG(42, 19))
	for range 1000 {
		m := d.submitted()
		for range 5 {
			d.terminal(m, uint8(1+rng.IntN(3)))
		}
	}
	d.closeTerminals()
	if c.dlSubmitted.Load() != c.dlAcknowledged.Load()+c.dlExpired.Load()+c.dlUnknown.Load() {
		t.Fatal("terminal states do not partition submitted")
	}
	if c.dlSubmitted.Load() != 1000 {
		t.Fatal("submission count")
	}
}

type terminalLossPath struct {
	path.PathConn
	enabled *atomic.Bool
	drops   *testkit.LossModel
}

func (p *terminalLossPath) WriteTo(b []byte, a net.Addr) (int, error) {
	if p.enabled.Load() && p.drops.Drop() {
		return len(b), nil
	}
	return p.PathConn.WriteTo(b, a)
}

func TestDeadlineTerminalRealTransport(t *testing.T) {
	for _, transport := range []string{"stream", "datagram"} {
		for _, delay := range []time.Duration{0, 20 * time.Millisecond, 120 * time.Millisecond} {
			t.Run(fmt.Sprintf("%s/%s", transport, delay), func(t *testing.T) {
				var loss atomic.Bool
				model, _ := testkit.NewLossModel(.18, 1, int64(delay)+42)
				p := mustPair(t, pairOpts{paths: func(tb testing.TB) (path.PathConn, path.PathConn) {
					a, b := testkit.MemPair(tb)
					return &terminalLossPath{a, &loss, model}, &terminalLossPath{b, &loss, model}
				}})
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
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
				f, err := p.cli.OpenFlow(ctx, "udp", WithDeadline(50*time.Millisecond, transport, 256))
				if err != nil {
					t.Fatal(err)
				}
				g := <-accepted
				loss.Store(true)
				defer g.Close()
				for range 50 {
					if err := f.Send([]byte("message")); err != nil {
						t.Fatal(err)
					}
				}
				time.Sleep(delay)
				f.Close()
				stats := p.cli.Stats()
				if stats.DeadlineExpired != stats.DeadlineExpiredUnsent+stats.DeadlineUnconfirmed {
					t.Fatalf("abandonment partition: %+v", stats)
				}
				if stats.DeadlineSubmitted != 50 || stats.DeadlineSubmitted != stats.DeadlineAcknowledged+stats.DeadlineExpiredUnsent+stats.DeadlineUnconfirmed+stats.DeadlineLostUnknown {
					t.Fatalf("bad terminal partition: %+v", stats)
				}
			})
		}
	}
}

func FuzzDeadlineTerminalAccounting(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 255})
	f.Fuzz(func(t *testing.T, events []byte) {
		c := &Conn{}
		d := &deadlineFlow{f: &flow{c: c}}
		var messages []*deadlineTerminal
		for _, e := range events {
			if e%4 == 0 {
				messages = append(messages, d.submitted())
			} else if len(messages) > 0 {
				d.terminal(messages[int(e)%len(messages)], e%3+1)
			}
		}
		d.closeTerminals()
		for _, m := range messages {
			d.terminal(m, 1)
		}
		if c.dlSubmitted.Load() != c.dlAcknowledged.Load()+c.dlExpired.Load()+c.dlUnknown.Load() {
			t.Fatal("terminal partition")
		}
	})
}
