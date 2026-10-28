package session

import (
	"testing"
	"testing/synctest"
	"time"
)

// A Deadline reservation survives between submissions, but it never installs
// a second bulk pacer. Connection headroom is enforced by the controller.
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
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("bulk acquired an independent rate clock: %v", elapsed)
		}
		if r := s.reservations[dg]; r == nil || !r.deadline || r.offered != 30000 {
			t.Fatal("Deadline demand lost between submissions")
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
