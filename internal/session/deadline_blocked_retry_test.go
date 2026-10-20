package session

import (
	"testing"
	"time"
)

func TestDeadlineBlockedRetryDoesNotBackoffWithoutTransmission(t *testing.T) {
	p := mustPair(t, pairOpts{})
	q := &p.cli.dlQueue
	q.once.Do(func() { q.wake = make(chan struct{}, 1) })
	f := p.cli.newFlow(1, "udp", Normal)
	defer f.shut()
	d := newDeadlineFlow(f, FlowOpen{DlMs: 500, DlTr: "datagram", DlWin: 256})
	d.datagram(deadlineMessage{body: []byte("blocked"), until: time.Now().Add(time.Second)})
	pending := d.pending[0]
	interval := pending.interval
	next := pending.next
	for i := 0; i < 100; i++ {
		d.tick(next.Add(time.Duration(i) * time.Millisecond))
	}
	if pending.interval != interval {
		t.Fatalf("unsent retry backed off %v to %v", interval, pending.interval)
	}
}
