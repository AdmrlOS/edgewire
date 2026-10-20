package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestQueuePreservesTransportExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Conn{done: make(chan struct{})}
		defer close(c.done)
		q := &c.dlQueue
		q.once.Do(func() { q.wake = make(chan struct{}, 1) })
		until := time.Now().Add(50 * time.Millisecond)
		c.queueDeadline([]byte{1}, until, Normal, nil, nil)
		c.queueDeadline([]byte{2}, time.Time{}, Critical, nil, nil)
		got := map[byte]time.Time{}
		go c.sendDeadlinePacketsWith(func(b []byte, expiry time.Time) error { got[b[0]] = expiry; return nil })
		synctest.Wait()
		if !got[1].Equal(until) || !got[2].IsZero() {
			t.Fatalf("expiry lost: %v", got)
		}
	})
}
