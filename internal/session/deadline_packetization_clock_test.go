package session

import (
	"testing"
	"time"
)

func TestDeadlineRetryWaitsForPacketization(t *testing.T) {
	p := mustPair(t, pairOpts{})
	q := &p.cli.dlQueue
	q.once.Do(func() { q.wake = make(chan struct{}, 1) })
	f := p.cli.newFlow(1, "udp", High)
	defer f.shut()
	d := newDeadlineFlow(f, FlowOpen{DlMs: 500, DlTr: "datagram", DlWin: 256})
	f.dl = d
	d.datagram(deadlineMessage{body: []byte("queued"), until: time.Now().Add(time.Second)})
	q.mu.Lock()
	cb := q.packets[0].complete
	q.packets = nil
	q.queuedBytes = 0
	q.mu.Unlock()
	d.mu.Lock()
	d.pending[0].inTransport = true
	d.mu.Unlock()
	cb(nil)
	d.mu.Lock()
	next := d.pending[0].next
	d.mu.Unlock()
	d.tick(next.Add(time.Millisecond))
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.packets) != 0 {
		t.Fatal("retry queued before first copy packetized")
	}
}
