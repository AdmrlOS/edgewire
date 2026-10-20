package session

import (
	"context"
	"testing"
	"time"
)

func TestLossyNegotiationAndUnprotectedFormat(t *testing.T) {
	p := mustPair(t, pairOpts{})
	go func() {
		r, e := p.dev.AcceptFlow(context.Background())
		if e == nil {
			f, e := r.Accept()
			if e == nil {
				b, e := f.Recv(context.Background())
				if e == nil {
					_ = f.Send(b)
				}
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	f, e := p.cli.OpenFlow(ctx, "udp", WithLossy(1000000, 40*time.Millisecond, 500000))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = f.Send([]byte("abc")); e != nil {
		t.Fatal(e)
	}
	b, e := f.Recv(ctx)
	if e != nil || string(b) != "abc" {
		t.Fatalf("echo=%q err=%v", b, e)
	}
	if p.cli.Stats().FECParitySent != 0 {
		t.Fatal("L=1 parity")
	}
	m := f.(MessageFlow)
	if m.MaxMessageSize() >= MaxMessage {
		t.Fatal("datagram maximum not reported")
	}
	if code(f.Send(make([]byte, m.MaxMessageSize()+1))) != MessageTooLarge {
		t.Fatal("oversize not refused")
	}
}
