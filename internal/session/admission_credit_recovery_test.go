package session

import (
	"testing"
	"testing/synctest"
	"time"
)

// Recovery must take a current weighted grant, not spend a grant from the
// round that overload yield removed. Critical remains a live competitor.
func TestOverloadRecoveryReacquiresWeightedCredit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		quit := make(chan struct{})
		defer close(quit)
		s := newSched(quit)
		m := &acquisitionCapacity{fakeBandwidth: 7762}
		m.established.Store(true)
		s.bandwidth = m
		bulk := &schedEntry{w: 4, bulk: true}
		command := &schedEntry{w: 4}
		ctrl := &schedEntry{w: 64, control: true}
		blocker := s.begin(ctrl)
		defer blocker.end()
		if _, err := s.acquire(&blocker, 1, quit, time.Time{}, 0); err != nil {
			t.Fatal(err)
		}
		s.offerDeadline(command, 144, 150*time.Millisecond)
		result := make(chan error, 1)
		go func() {
			_, err := s.write(bulk, Normal, make([]byte, 64), func(b []byte) (int, error) {
				s.mu.Lock()
				defer s.mu.Unlock()
				if _, ok := s.set[bulk]; !ok || !bulk.reg {
					t.Error("recovered write bypassed weighted registration")
				}
				if want := s.share(bulk) - len(b); bulk.credit != want {
					t.Errorf("recovered credit=%d want current share minus write=%d", bulk.credit, want)
				}
				return len(b), nil
			}, quit, func() time.Time { return time.Now().Add(time.Second) })
			result <- err
		}()
		synctest.Wait()
		s.mu.Lock()
		if bulk.reg || bulk.credit != 0 {
			t.Errorf("yield retained registration/credit: %v/%d", bulk.reg, bulk.credit)
		}
		s.mu.Unlock()
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if bulk.inWrite != 0 {
			t.Errorf("ticket leaked: %d", bulk.inWrite)
		}
	})
}
