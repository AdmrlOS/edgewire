package path

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/signal"
)

// holdSig blocks Send while held, like a NATS Publish stuck behind a
// reconnect over the new uplink (nc.mu is held during the dial/handshake).
type holdSig struct {
	signal.Signaler
	hold    atomic.Bool
	release chan struct{}
	log     chan string
}

func (h *holdSig) Send(ctx context.Context, f signal.Frame) error {
	if h.hold.Load() {
		select {
		case <-h.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	select {
	case h.log <- f.T:
	default:
	}
	return h.Signaler.Send(ctx, f)
}

// The signalling connection of a device that changed address reconnects over
// a 3-RTT handshake while the new interface is gathering. A restart must not
// serialise the two: gathering starts at once, and the restart frame still
// precedes every candidate of its generation on the wire.
func TestRestartGathersWhileSignallingIsStalled(t *testing.T) {
	cs, ds := signal.NewMemPair()
	hs := &holdSig{Signaler: cs, release: make(chan struct{}), log: make(chan string, 64)}
	dev, err := NewICE(ICEConfig{IncludeLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := NewICE(ICEConfig{IncludeLoopback: true, Controlling: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close(); dev.Close() })
	ctx := context.Background()
	dev.WaitGathered(ctx, GatherWait)
	if err := dev.Start(ctx, ds, nil); err != nil {
		t.Fatal(err)
	}
	info, _ := dev.Local()
	if err := cli.Start(ctx, hs, &info); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*ICEPath{cli, dev} {
		if err := p.Wait(ctx, 10*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	for len(hs.log) > 0 {
		<-hs.log
	}
	hs.hold.Store(true)
	done := make(chan error, 1)
	go func() { done <- cli.Restart() }()
	deadline := time.After(10 * time.Second)
	for {
		l, _ := cli.Local()
		if len(l.Candidates) > 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("no candidate gathered while the restart frame is stuck in signalling")
		case <-time.After(20 * time.Millisecond):
		}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second): // generous: only an unbounded wait on the held send is the bug
		t.Fatal("Restart blocked on the signalling send")
	}
	close(hs.release)
	hs.hold.Store(false)
	var order []string
	for len(order) < 2 {
		select {
		case f := <-hs.log:
			order = append(order, f)
		case <-time.After(3 * time.Second):
			t.Fatalf("frames after release: %v", order)
		}
	}
	if order[0] != signal.TRestart {
		t.Fatalf("first frame after the stall is %q, want the restart frame (order %v)", order[0], order)
	}
}
