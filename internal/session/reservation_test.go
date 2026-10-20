package session

import (
	"testing"
	"testing/synctest"
	"time"
)

// A bulk writer cannot consume a deadline flow's admitted bandwidth while
// that flow is between submissions, even at the same priority.
func TestDeadlineReservationSurvivesSubmissionGap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		s.bandwidth = fakeBandwidth(600000)
		bulk, dg := &schedEntry{w: 4}, &schedEntry{w: 4}
		bulk.active.Store(1)
		s.offer(dg, 30000)
		start := time.Now()
		for i := 0; i < 25; i++ {
			if err := s.reserve(bulk, 1200, nil, time.Time{}); err != nil {
				t.Fatal(err)
			}
		}
		if elapsed := time.Since(start); elapsed < 80*time.Millisecond {
			t.Fatalf("bulk spent reserved deadline capacity: 30KB in %v", elapsed)
		}
	})
}

func TestReservationLeavesBulkProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		s.bandwidth = fakeBandwidth(600000)
		dg, bulk := &schedEntry{w: 16}, &schedEntry{w: 4}
		s.offer(dg, 600000)
		start := time.Now()
		if err := s.reserve(bulk, 1200, nil, time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if time.Since(start) > 100*time.Millisecond {
			t.Fatal("bulk starved")
		}
	})
}
