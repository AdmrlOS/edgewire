package session

import (
	"testing"
	"time"
)

func TestDeadlineRetransmissionBackoff(t *testing.T) {
	p := mustPair(t, pairOpts{})
	f := p.cli.newFlow(1, "udp", Normal)
	f.dl = newDeadlineFlow(f, FlowOpen{DlMs: 500, DlTr: "datagram", DlWin: 256})
	defer f.shut()
	now := time.Now()
	f.dl.datagram(deadlineMessage{body: []byte("retry"), until: now.Add(time.Second)})
	d := f.dl
	limit := time.Now().Add(time.Second)
	for {
		d.mu.Lock()
		queued := d.pending[0].queued
		d.mu.Unlock()
		if !queued {
			break
		}
		if time.Now().After(limit) {
			t.Fatal("first send did not complete")
		}
		time.Sleep(time.Millisecond)
	}
	d.mu.Lock()
	pending := d.pending[0]
	initial := pending.interval
	at := pending.next
	d.mu.Unlock()
	d.tick(at.Add(time.Millisecond))
	d.mu.Lock()
	defer d.mu.Unlock()
	if pending.interval != initial*3/2 {
		t.Fatalf("interval=%v initial=%v", pending.interval, initial)
	}
	if pending.next.Sub(at.Add(time.Millisecond)) != initial*3/2 {
		t.Fatalf("next interval=%v want %v", pending.next.Sub(at.Add(time.Millisecond)), initial*3/2)
	}
}
