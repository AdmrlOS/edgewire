package path

import (
	"context"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/signal"
)

// An arbitrary Signaler need not honor context (NATS Publish can be waiting
// for its reconnect lock). The Pion callback must still return on its own.
type stuckRestartSig struct {
	signal.Signaler
	entered chan context.Context
	release chan struct{}
}

func (s *stuckRestartSig) Send(ctx context.Context, f signal.Frame) error {
	if f.T == signal.TRestart {
		s.entered <- ctx
		<-s.release
		return context.DeadlineExceeded
	}
	return s.Signaler.Send(ctx, f)
}

func TestRestartCallbackBoundedWithUnresponsiveSignaler(t *testing.T) {
	cs, ds := signal.NewMemPair()
	defer ds.Close()
	s := &stuckRestartSig{Signaler: cs, entered: make(chan context.Context, 1), release: make(chan struct{})}
	p, err := NewICE(ICEConfig{IncludeLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	defer close(s.release)
	p.WaitGathered(context.Background(), GatherWait)
	p.mu.Lock()
	p.sig = s
	p.mu.Unlock()
	if err := p.Restart(); err != nil {
		t.Fatal(err)
	}
	sendctx := <-s.entered
	if _, ok := sendctx.Deadline(); !ok {
		t.Error("restart Send has no deadline")
	}
	done := make(chan struct{})
	go func() { p.onLocalCandidate(nil); close(done) }()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("Pion callback blocked on unresponsive restart Send")
	}
	// The peer drops future-generation candidates. Keep them in the agent for
	// Resend instead of emitting EOF/candidates before a successful restart.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if f, err := ds.Recv(ctx); err == nil {
		t.Fatalf("sent frame before restart delivery: %+v", f)
	}
}
