package session

import (
	"context"
	"testing"
	"time"
)

func TestLossyDefaultOverheadCap(t *testing.T) {
	p := mustPair(t, pairOpts{})
	result := make(chan uint32, 1)
	go func() {
		r, e := p.dev.AcceptFlow(context.Background())
		if e != nil {
			return
		}
		result <- r.lossy.OvhPPM
		_, _ = r.Accept()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	f, e := p.cli.OpenFlow(ctx, "udp")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if got := <-result; got != 1000000 {
		t.Fatalf("default O=%d ppm", got)
	}
}
