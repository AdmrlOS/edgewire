package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestDeadlineReservationPacesRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		s.bandwidth = fakeBandwidth(600000)
		bulk, dg := &schedEntry{w: 4}, &schedEntry{w: 16}
		bulk.active.Store(1)
		s.reserve(bulk, 1200, nil, time.Time{})
		s.offer(dg, 336)
		start := time.Now()
		admitted := 0
		for range 100 {
			if err := s.reserve(dg, 336, nil, start.Add(time.Second)); err == nil {
				admitted++
			}
		}
		if admitted > 4 || time.Now() != start {
			t.Fatalf("retry admission must bound backlog without serial timer waits: %d %v", admitted, time.Since(start))
		}
	})
}
