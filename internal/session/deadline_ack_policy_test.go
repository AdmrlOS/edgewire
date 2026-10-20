package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestDeadlineAckPolicy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Conn{done: make(chan struct{})}
		c.dlQueue.once.Do(func() { c.dlQueue.wake = make(chan struct{}, 1) })
		f := &flow{c: c, id: 1, in: make(chan []byte, 32), done: make(chan struct{})}
		d := &deadlineFlow{f: f, open: FlowOpen{DlTr: "datagram"}, rx: newDeadlineWindow(256)}
		queued := func() int { c.dlQueue.mu.Lock(); defer c.dlQueue.mu.Unlock(); return len(c.dlQueue.packets) }
		data := func(id uint32) { d.onDatagram((deadlineData{ID: id, Body: []byte("x")}).appendTo(nil)) }
		data(0)
		time.Sleep(time.Millisecond)
		d.ack(time.Now())
		if queued() != 0 {
			t.Fatal("ACK flushed first DATA before 5 ms")
		}
		data(1)
		d.ack(time.Now())
		if queued() != 1 {
			t.Fatal("second DATA did not prompt ACK")
		}
		data(3)
		d.ack(time.Now())
		if queued() != 1 {
			t.Fatal("ACK rate exceeded one per ms")
		}
		time.Sleep(time.Millisecond)
		d.ack(time.Now())
		if queued() != 2 {
			t.Fatal("gap did not prompt ACK")
		}
		data(4)
		time.Sleep(5 * time.Millisecond)
		d.ack(time.Now())
		if queued() != 3 {
			t.Fatal("first DATA not ACKed within 5 ms")
		}
	})
}

func TestDeadlineAckRetriesQueuePressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Conn{done: make(chan struct{})}
		q := &c.dlQueue
		q.once.Do(func() { q.wake = make(chan struct{}, 1) })
		q.queuedBytes = 1200
		f := &flow{c: c, id: 1, in: make(chan []byte, 32), done: make(chan struct{})}
		d := &deadlineFlow{f: f, open: FlowOpen{DlTr: "datagram"}, rx: newDeadlineWindow(256)}
		d.onDatagram((deadlineData{ID: 0}).appendTo(nil))
		time.Sleep(5 * time.Millisecond)
		d.ack(time.Now())
		synctest.Wait()
		d.mu.Lock()
		pending := d.ackPending
		d.mu.Unlock()
		if !pending {
			t.Fatal("full queue discarded pending ACK")
		}
		q.mu.Lock()
		q.queuedBytes = 0
		q.mu.Unlock()
		d.ack(time.Now())
		synctest.Wait()
		q.mu.Lock()
		n := len(q.packets)
		q.mu.Unlock()
		if n != 1 {
			t.Fatal("ACK not retried after pressure eased")
		}
	})
}
