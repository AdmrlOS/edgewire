package session

import (
	"testing"
	"time"
)

func TestDeadlineFlowCloseCancelsQueuedData(t *testing.T) {
	p := mustPair(t, pairOpts{})
	q := &p.cli.dlQueue
	q.once.Do(func() { q.wake = make(chan struct{}, 1) })
	f := p.cli.newFlow(1, "udp", Normal)
	f.dl = newDeadlineFlow(f, FlowOpen{DlMs: 500, DlTr: "datagram", DlWin: 256})
	f.dl.datagram(deadlineMessage{body: []byte("closed"), until: time.Now().Add(time.Second)})
	packet := q.packets[0]
	f.shut()
	select {
	case <-packet.done:
	default:
		t.Fatal("closed flow left DATA eligible to send")
	}
}
