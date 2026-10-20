package session

import (
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestSharedPacingBoundsBulkAndDeadlineAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		quit := make(chan struct{})
		defer close(quit)
		s := newSched(quit)
		s.bandwidth = fakeBandwidth(12000)
		start := time.Now()
		for range 10 {
			if err := s.pace(1200, quit, time.Time{}); err != nil {
				t.Fatal(err)
			}
		}
		if time.Since(start) < 900*time.Millisecond {
			t.Fatal("bulk bypasses measured capacity")
		}
		if err := s.pace(1200, quit, time.Now().Add(time.Millisecond)); err != os.ErrDeadlineExceeded {
			t.Fatalf("deadline reservation: %v", err)
		}
	})
}
