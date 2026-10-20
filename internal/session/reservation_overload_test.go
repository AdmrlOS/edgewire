package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestReservationRejectsBacklogBeforeExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		s.bandwidth = fakeBandwidth(600000)
		dg, bulk := &schedEntry{w: 4}, &schedEntry{w: 4}
		bulk.active.Store(1)
		s.offer(dg, 60000)
		if err := s.reserve(bulk, 1200, nil, time.Time{}); err != nil {
			t.Fatal(err)
		}
		s.paceMu.Lock()
		s.reservations[dg].admitNext = time.Now().Add(20 * time.Millisecond)
		s.paceMu.Unlock()
		if s.offer(dg, 256) {
			t.Fatal("backlog admitted")
		}
	})
}
