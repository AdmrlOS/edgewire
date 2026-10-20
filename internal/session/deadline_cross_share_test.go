package session

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestDeadlineQueueSharesStreamScheduler(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		done := make(chan struct{})
		defer close(done)
		s := newSched(done)
		bulk := schedEntry{w: Normal.Weight(), reg: true, inWrite: 1, credit: 1, last: time.Now()}
		s.set[&bulk] = struct{}{}
		s.slow.Store(true)
		c := &Conn{done: done, sched: s}
		q := &c.dlQueue
		q.wake = make(chan struct{}, 1)
		q.once.Do(func() {})
		q.recordSent(time.Now(), 100000)
		var sends atomic.Int64
		go c.sendDeadlinePacketsWith(func([]byte, time.Time) error { sends.Add(1); return nil })
		for i := 0; i < 100; i++ {
			body := make([]byte, 1000)
			body[0] = 1
			body[1] = dlDataKind
			if !c.queueDeadline(body, time.Now().Add(time.Second), Normal, done, nil) {
				t.Fatal("admission")
			}
		}
		synctest.Wait()
		// A Normal contender cannot drain 1000 bytes behind a bulk contender
		// retaining credit if the scheduler's first share is exhausted.
		if sends.Load() == 100 {
			t.Fatal("datagrams bypass the stream scheduler")
		}
	})
}
