package session

import (
	"testing"
	"time"
)

func TestDeadlineQueueExpiresBeforeQUIC(t *testing.T) {
	p := mustPair(t, pairOpts{})
	before := p.cli.dgSent.Load()
	p.cli.queueDeadline([]byte{0}, time.Now().Add(-time.Second), Normal, p.cli.done, nil)
	time.Sleep(10 * time.Millisecond)
	if p.cli.dgSent.Load() != before {
		t.Fatal("expired packet sent")
	}
}
func TestDeadlineAutoOnLiveFlow(t *testing.T) {
	p := mustPair(t, pairOpts{})
	ctx := ctx10(t)
	go acceptFlows(p.dev)
	f, err := p.cli.OpenFlow(ctx, "udp", WithDeadline(150*time.Millisecond, "auto", 4096))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := 0; i < 600; i++ {
		if err := f.Send([]byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	d := f.(*flow).dl
	deadline := time.Now().Add(time.Second)
	for {
		d.mu.Lock()
		dg := d.auto.datagram
		d.mu.Unlock()
		if dg {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("never switched")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(3100 * time.Millisecond)
	_ = f.Send([]byte("idle"))
	deadline = time.Now().Add(time.Second)
	for {
		d.mu.Lock()
		dg := d.auto.datagram
		d.mu.Unlock()
		if !dg {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("never returned to stream")
		}
		time.Sleep(time.Millisecond)
	}
}
