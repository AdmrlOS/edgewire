package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestCopaOverloadedLatencyYieldsBulk(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		s.bandwidth = &slackCapacity{}
		bulk, dg := &schedEntry{w: 4}, &schedEntry{w: 4}
		s.offerDeadline(dg, 300000, 50*time.Millisecond)
		done := make(chan struct{})
		returned := make(chan struct{})
		go func() { _ = s.reserve(bulk, 1200, done, time.Time{}); close(returned) }()
		synctest.Wait()
		select {
		case <-returned:
			t.Fatal("bulk admitted while latency demand exceeds capacity")
		default:
		}
		close(done)
		synctest.Wait()
	})
}
