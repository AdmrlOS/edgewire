package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestDeadlineQueueCongestionExpiresBeforeFirstOrRetrySend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Conn{done: make(chan struct{})}
		defer close(c.done)
		q := &c.dlQueue
		q.once.Do(func() { q.wake = make(chan struct{}, 1) })
		until := time.Now().Add(10 * time.Millisecond)
		release := make(chan struct{})
		calls := 0
		send := func([]byte, time.Time) error {
			calls++
			if calls == 1 {
				<-release
			}
			return nil
		}
		c.queueDeadline([]byte{0}, until, Normal, nil, nil)
		// Model a first transmission and a retry held behind the sole blocked Add.
		c.queueDeadline([]byte{1}, until, Normal, nil, nil)
		c.queueDeadline([]byte{2}, until, Normal, nil, nil)
		go c.sendDeadlinePacketsWith(send)
		synctest.Wait()
		time.Sleep(11 * time.Millisecond)
		close(release)
		synctest.Wait()
		if calls != 1 {
			t.Fatalf("%d calls: expired first/retry reached QUIC", calls)
		}
	})
}
