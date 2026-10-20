package session

import (
	"testing"
	"time"
)

// Hold the connection queue at its public boundary, just as a blocked QUIC
// sender does, so an ACK races with queued retransmissions deterministically.
func TestDeadlineAckCancelsQueuedRetransmissions(t *testing.T) {
	p := mustPair(t, pairOpts{})
	q := &p.cli.dlQueue
	q.once.Do(func() { q.wake = make(chan struct{}, 1) })
	f := p.cli.newFlow(1, "udp", Normal)
	defer f.shut()
	d := newDeadlineFlow(f, FlowOpen{DlMs: 500, DlTr: "datagram", DlWin: 256})
	d.datagram(deadlineMessage{body: []byte("queued"), until: time.Now().Add(time.Second)})
	q.mu.Lock()
	packet := q.packets[0]
	q.mu.Unlock()
	ack, _ := (deadlineAck{Cum: 1}).appendTo(nil)
	d.onDatagram(ack)
	select {
	case <-packet.done:
	default:
		t.Fatal("ACK left queued retransmission eligible for transmission")
	}
}

func TestDeadlineAutoObservesSubmissionWhileSenderBlocked(t *testing.T) {
	p := mustPair(t, pairOpts{})
	f := p.cli.newFlow(1, "udp", Normal)
	defer f.shut()
	d := newDeadlineFlow(f, FlowOpen{DlMs: 500, DlTr: "auto", DlWin: 256})
	for i := 0; i < 500; i++ {
		if err := d.send([]byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.auto.datagram {
		t.Fatal("submission rate ignored until sender dequeues")
	}
}
