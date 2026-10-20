package session

import (
	"testing"
	"time"
)

func TestDeadlineFullQueueDoesNotAdvanceRetryBackoff(t *testing.T) {
	p := mustPair(t, pairOpts{})
	q := &p.cli.dlQueue
	q.once.Do(func() { q.wake = make(chan struct{}, 1) })
	q.queuedBytes = 1200
	f := p.cli.newFlow(1, "udp", Normal)
	defer f.shut()
	d := newDeadlineFlow(f, FlowOpen{DlMs: 500, DlTr: "datagram", DlWin: 256})
	now := time.Now()
	d.datagram(deadlineMessage{body: []byte("blocked"), until: now.Add(time.Second)})
	pending := d.pending[0]
	interval := pending.interval
	for i := 0; i < 100; i++ {
		d.tick(now.Add(time.Duration(i) * time.Millisecond))
	}
	if pending.interval != interval {
		t.Fatalf("queue rejection backed off %v to %v", interval, pending.interval)
	}
}
