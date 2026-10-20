package session

import (
	"testing"
	"time"
)

func TestDeadlineRetryClockStartsAfterTransportAdmission(t *testing.T) {
	p := mustPair(t, pairOpts{})
	q := &p.cli.dlQueue
	q.once.Do(func() { q.wake = make(chan struct{}, 1) })
	f := p.cli.newFlow(1, "udp", High)
	defer f.shut()
	d := newDeadlineFlow(f, FlowOpen{DlMs: 500, DlTr: "datagram", DlWin: 256})
	d.datagram(deadlineMessage{body: []byte("blocked"), until: time.Now().Add(time.Second)})
	q.mu.Lock()
	var callback func(error)
	for _, item := range q.packets {
		callback = item.complete
	}
	q.mu.Unlock()
	if callback == nil {
		t.Fatal("missing queued transmission")
	}
	time.Sleep(50 * time.Millisecond)
	completed := time.Now()
	callback(nil)
	d.mu.Lock()
	defer d.mu.Unlock()
	pending := d.pending[0]
	if pending.next.Before(completed.Add(pending.interval)) {
		t.Fatalf("retry due %v before transport admission + RTO %v", pending.next, completed.Add(pending.interval))
	}
}
