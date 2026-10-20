package session

import (
	"context"
	"testing"
	"time"
)

func TestLossyNegotiatesCauchy(t *testing.T) {
	p := mustPair(t, pairOpts{})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	accepted := make(chan Flow, 1)
	go func() {
		r, e := p.dev.AcceptFlow(ctx)
		if e != nil {
			return
		}
		f, e := r.Accept()
		if e == nil {
			accepted <- f
		}
	}()
	f, e := p.cli.OpenFlow(ctx, "udp", WithLossy(10000, 150*time.Millisecond, 1000000))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	g := <-accepted
	defer g.Close()
	if _, ok := f.(*flow).tx.coder.(*cauchyCoder); !ok {
		t.Fatalf("coder %T", f.(*flow).tx.coder)
	}
	if e := f.Send([]byte("probe")); e != nil {
		t.Fatal(e)
	}
	b, e := g.Recv(ctx)
	if e != nil || string(b) != "probe" {
		t.Fatal(string(b), e)
	}
}
