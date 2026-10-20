package session

import (
	"testing"
	"time"
)

func TestDeadlineDuplicateAndWindowDelivery(t *testing.T) {
	p := mustPair(t, pairOpts{})
	f := p.dev.newFlow(1, "udp", Normal)
	f.enableDeadline(FlowOpen{DlMs: 50, DlTr: "datagram", DlWin: 256})
	defer f.shut()
	b := deadlineData{ID: 0, Low: 0, Body: []byte("once")}.appendTo(nil)
	f.onDatagram(b)
	f.onDatagram(b)
	f.onDatagram(deadlineData{ID: 256, Low: 0, Body: []byte("outside")}.appendTo(nil))
	if len(f.in) != 1 {
		t.Fatalf("deliveries %d", len(f.in))
	}
}
func TestDeadlineExpiredQueuedMessageCounts(t *testing.T) {
	p := mustPair(t, pairOpts{})
	f := p.dev.newFlow(1, "udp", Normal)
	f.enableDeadline(FlowOpen{DlMs: 10, DlTr: "stream", DlWin: 256})
	defer f.shut()
	f.dl.stream(deadlineMessage{body: []byte("expired"), until: time.Now().Add(-time.Second)})
	if p.dev.dlExpired.Load() != 1 {
		t.Fatalf("expired=%d", p.dev.dlExpired.Load())
	}
}
