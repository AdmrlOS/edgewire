package session

import (
	"context"
	"testing"
	"time"
)

func TestLossyDefaultUsesFec2(t *testing.T) {
	p := mustPair(t, pairOpts{})
	go func() {
		r, e := p.dev.AcceptFlow(context.Background())
		if e == nil {
			_, _ = r.Accept()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	f, e := p.cli.OpenFlow(ctx, "udp")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if f.(*flow).rx == nil || f.(*flow).tx.control == nil {
		t.Fatal("default Lossy still uses unsupported format")
	}
}
