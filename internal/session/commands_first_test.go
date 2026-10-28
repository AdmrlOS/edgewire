package session

import (
	"testing"
	"testing/synctest"
	"time"
)

// An independent capacity model must not be clipped to application delivery.
type capacityModel struct{ fakeBandwidth }

func (capacityModel) Capacity() (int64, time.Duration, bool) {
	return 2_500_000, 200 * time.Millisecond, true
}

func TestCommandsFirstUsesCapacityNotPacedDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		s.bandwidth = capacityModel{fakeBandwidth(300_000)}
		bulk, command := &schedEntry{w: 4}, &schedEntry{w: 4}
		start := time.Now()
		for i := 0; i < 1000; i++ {
			s.offer(command, 3) // tiny periodic command demand
			if err := s.reserve(bulk, 1200, nil, time.Time{}); err != nil {
				t.Fatal(err)
			}
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("independent application gate delayed bulk by %v", elapsed)
		}
	})
}
