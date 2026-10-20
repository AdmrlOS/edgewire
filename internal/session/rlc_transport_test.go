package session

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestRLCNegotiationRoundTrip(t *testing.T) {
	p := mustPair(t, pairOpts{})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		r, e := p.dev.AcceptFlow(ctx)
		if e != nil {
			return
		}
		f, e := r.Accept()
		if e != nil {
			return
		}
		b, e := f.Recv(ctx)
		if e == nil {
			f.Send(b)
		}
	}()
	o := lossyOption{FlowOpen{Rel: RelLossy, LossPPM: 1000, LatMs: 300, OvhPPM: 1000000, FEC: &FECSpec{Coder: "rlc"}}}
	f, e := p.cli.OpenFlow(ctx, "udp", o)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = f.Send([]byte("rlc")); e != nil {
		t.Fatal(e)
	}
	b, e := f.Recv(ctx)
	if e != nil || !bytes.Equal(b, []byte("rlc")) {
		t.Fatalf("%q %v", b, e)
	}
}
