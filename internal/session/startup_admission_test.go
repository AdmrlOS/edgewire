package session

import (
	"testing"
	"testing/synctest"
	"time"
)

type startupEstimate struct{ fakeBandwidth }

func (startupEstimate) AdmissionEstablished() bool { return false }
func (startupEstimate) BootstrapRate() int64       { return 600000 }

func TestCameraStartupAdmissionIndependentOfEstimate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		s.bandwidth = startupEstimate{fakeBandwidth(1000)}
		bulk, camera := &schedEntry{w: 4, bulk: true}, &schedEntry{w: 4}
		bulk.active.Store(1)
		s.reservations = map[*schedEntry]*reservation{bulk: {last: time.Now()}}
		admitted := 0
		for frame := 0; frame < 180; frame++ {
			s.reservations[bulk].last = time.Now()
			for pos := 0; pos < 11; pos++ {
				if s.offerLossy(camera, 1180, 150*time.Millisecond) {
					admitted++
				}
			}
			time.Sleep(time.Second / 30)
		}
		t.Logf("camera startup admitted %d/1980", admitted)
		if admitted < 1961 {
			t.Fatalf("startup admission %d/1980 < 99%%", admitted)
		}
	})
}
