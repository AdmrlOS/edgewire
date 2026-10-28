package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestLossyAdmissionAcceptsCameraFrameBursts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		s.bandwidth = fakeBandwidth(1875000)
		bulk, video := &schedEntry{w: 4}, &schedEntry{w: 4}
		bulk.active.Store(1)
		s.reservations = map[*schedEntry]*reservation{bulk: {last: time.Now()}}
		accepted := 0
		for frame := 0; frame < 300; frame++ {
			s.reservations[bulk].last = time.Now()
			for packet := 0; packet < 11; packet++ {
				if s.offerLossy(video, deadlineWireBytes(1100), 150*time.Millisecond) {
					accepted++
				}
			}
			time.Sleep(time.Second / 30)
		}
		if accepted != 3300 {
			t.Fatalf("camera source admission dropped %d/3300 despite spare capacity", 3300-accepted)
		}
	})
}
