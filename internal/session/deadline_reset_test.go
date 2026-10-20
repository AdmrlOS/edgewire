package session

import (
	"github.com/AdmrlOS/quic-go"
	"io"
	"testing"
	"time"
)

func TestDeadlineResetDropsPartialMessage(t *testing.T) {
	p := mustPair(t, pairOpts{})
	ctx := ctx10(t)
	go acceptFlows(p.dev)
	f, err := p.cli.OpenFlow(ctx, "udp", WithDeadline(50*time.Millisecond, "stream", 4096))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	qs, err := p.cli.q.OpenUniStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = qs.Write(append(appendVarint(appendVarint(nil, uniKindDeadline), f.ID()), []byte("partial")...))
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(50*time.Millisecond, func() { qs.CancelWrite(quic.StreamErrorCode(DeadlineExpired)) })
	deadline := time.Now().Add(time.Second)
	for {
		p.dev.fmu.Lock()
		df := p.dev.flows[f.ID()]
		p.dev.fmu.Unlock()
		if df != nil {
			if len(df.in) != 0 {
				t.Fatal("partial delivered")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no flow")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(80 * time.Millisecond)
	p.dev.fmu.Lock()
	df := p.dev.flows[f.ID()]
	p.dev.fmu.Unlock()
	if len(df.in) != 0 {
		t.Fatal("reset delivered")
	}
	// The reset itself is visible on the peer's stream rather than an EOF.
	if _, err := qs.Write([]byte("later")); err == nil || err == io.EOF {
		t.Fatalf("write after reset: %v", err)
	}
}
