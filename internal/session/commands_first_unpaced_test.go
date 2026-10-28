package session

import (
	"testing"
	"testing/synctest"
	"time"
)

// Forced latency policy without latency traffic must never become a second
// application pacer in front of BBR's bandwidth acquisition.
func TestCommandsFirstForcedLatencyBulkFillsLink(t *testing.T) {
	t.Setenv("EW_FACTOR_MODE", "on")
	synctest.Test(t, func(t *testing.T) {
		got, _, err := runCappedBulk(t, "bbr", 100, 230*time.Millisecond, 100*time.Millisecond, 10*time.Second, 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if got*8/1e6 < 85 {
			t.Fatalf("forced latency bulk %.2f Mbit/s < 85", got*8/1e6)
		}
	})
}

func TestCommandsFirstBulkHasNoIndependentPacer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		s.bandwidth = fakeBandwidth(600000)
		s.forceLatency = true
		start := time.Now()
		bulk := &schedEntry{w: 4, bulk: true}
		for i := 0; i < 100; i++ {
			if err := s.reserve(bulk, 1200, nil, time.Time{}); err != nil {
				t.Fatal(err)
			}
		}
		if d := time.Since(start); d != 0 {
			t.Fatalf("bulk independently paced for %v", d)
		}
	})
}
