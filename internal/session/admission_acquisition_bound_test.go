package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestUnestablishedCapacityDoesNotBypassOverloadPolicy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		s.bandwidth = &acquisitionCapacity{fakeBandwidth: 7762}
		bulk, command := &schedEntry{w: 4, bulk: true}, &schedEntry{w: 4}
		s.offerDeadline(command, 100000, 150*time.Millisecond)
		done := make(chan struct{})
		result := make(chan error, 1)
		go func() {
			_, err := s.write(bulk, Normal, []byte{1}, func(b []byte) (int, error) { t.Error("acquisition bypassed overload budget"); return len(b), nil }, done, func() time.Time { return time.Time{} })
			result <- err
		}()
		synctest.Wait()
		time.Sleep(20 * time.Millisecond)
		close(done)
		if err := <-result; err == nil {
			t.Fatal("overloaded acquisition did not yield")
		}
	})
}
