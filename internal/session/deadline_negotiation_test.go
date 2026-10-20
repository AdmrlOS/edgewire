package session

import (
	"testing"
	"time"
)

func TestDeadlineWindowNegotiation(t *testing.T) {
	p := mustPair(t, pairOpts{})
	ctx := ctx10(t)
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
	f, err := p.cli.OpenFlow(ctx, "udp", WithDeadline(150*time.Millisecond, "datagram", 256))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	g := <-accepted
	cli, dev := f.(*flow).dl, g.(*flow).dl
	if cli.rx.size != 256 || dev.rx.size != 4096 {
		t.Fatalf("rx windows client=%d device=%d", cli.rx.size, dev.rx.size)
	}
	if cli.txWindow.Load() != 4096 || dev.txWindow.Load() != 256 {
		t.Fatalf("tx windows client=%d device=%d", cli.txWindow.Load(), dev.txWindow.Load())
	}
}
