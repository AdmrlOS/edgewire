package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestReservationAdmissionBoundsDeadlineQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		s.bandwidth = fakeBandwidth(600000)
		bulk, dg := &schedEntry{w: 4}, &schedEntry{w: 4}
		bulk.active.Store(1)
		if err := s.reserve(bulk, 1200, nil, time.Time{}); err != nil {
			t.Fatal(err)
		}
		admitted := 0
		for i := 0; i < 100; i++ {
			if s.offer(dg, 300) {
				admitted++
			}
		}
		if admitted > 4 {
			t.Fatalf("admitted %d packets to 2ms queue", admitted)
		}
	})
}
