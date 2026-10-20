package session

import (
	"context"
	"testing"
	"time"
)

func TestLossyTransportExpiryIsDrop(t *testing.T) {
	done := make(chan struct{})
	defer close(done)
	c := &Conn{done: done, sched: newSched(done)}
	c.dlQueue.once.Do(func() { c.dlQueue.wake = make(chan struct{}, 1) })
	go c.sendDeadlinePacketsWith(func([]byte, time.Time) error { return context.DeadlineExceeded })
	if err := c.sendQueuedDatagram([]byte{1, 0}, Normal, done, time.Now().Add(time.Second)); err != errBudget {
		t.Fatalf("transport expiry=%v want budget drop", err)
	}
}
