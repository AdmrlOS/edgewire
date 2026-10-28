package session

import (
	"testing"
	"testing/synctest"
	"time"
)

type measuredCapacity struct{ fakeBandwidth }

func (*measuredCapacity) ObservedCapacity() (int64, bool) { return 2_000_000, true }
func TestLatencyAdmissionUsesObservedCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		s.bandwidth = &measuredCapacity{fakeBandwidth: 250000}
		bulk, video := &schedEntry{w: 4}, &schedEntry{w: 4}
		bulk.active.Store(1)
		s.reservations = map[*schedEntry]*reservation{bulk: {last: time.Now()}}
		admitted := 0
		for i := 0; i < 100; i++ {
			if s.offer(video, 1200) {
				admitted++
			}
			time.Sleep(3200 * time.Microsecond)
		}
		if admitted < 99 {
			t.Fatalf("admitted %d%% of video despite sufficient observed total capacity", admitted)
		}
	})
}
