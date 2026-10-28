package session

import (
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type acquisitionCapacity struct {
	fakeBandwidth
	established atomic.Bool
}

func (m *acquisitionCapacity) Capacity() (int64, time.Duration, bool) {
	return int64(m.fakeBandwidth), 230 * time.Millisecond, true
}
func (m *acquisitionCapacity) AdmissionEstablished() bool { return m.established.Load() }
func (m *acquisitionCapacity) BootstrapRate() int64       { return 384000 }

// Established overload must yield bulk without stranding the round's credit.
func TestOverloadYieldDoesNotStarveCritical(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		quit := make(chan struct{})
		defer close(quit)
		s := newSched(quit)
		m := &acquisitionCapacity{fakeBandwidth: 7762}
		m.established.Store(true)
		s.bandwidth = m
		bulk, command, ctrl := &schedEntry{w: 4, bulk: true}, &schedEntry{w: 4}, &schedEntry{w: 64, control: true}
		// Retain credit from an earlier small Write on the same stream.
		bulk.reg, bulk.credit, bulk.last = true, schedMinShare, time.Now()
		s.set[bulk] = struct{}{}
		s.slow.Store(true)
		s.offerDeadline(command, 144, 150*time.Millisecond)
		blocker := s.begin(ctrl)
		defer blocker.end()
		var bytes atomic.Int64
		bulkDone := make(chan error, 1)
		go func() {
			_, err := s.write(bulk, Normal, make([]byte, 64), func(b []byte) (int, error) { bytes.Add(int64(len(b))); return len(b), nil }, quit, func() time.Time { return time.Now().Add(time.Second) })
			bulkDone <- err
		}()
		synctest.Wait()
		controlDone := make(chan error, 1)
		go func() {
			for range 30 {
				if _, err := s.write(ctrl, Critical, make([]byte, 109), func(b []byte) (int, error) { return len(b), nil }, quit, func() time.Time { return time.Now().Add(50 * time.Millisecond) }); err != nil {
					controlDone <- err
					return
				}
			}
			controlDone <- nil
		}()
		// Keep overload present beyond the Critical deadline, then let it expire.
		for range 5 {
			time.Sleep(20 * time.Millisecond)
			s.offerDeadline(command, 144, 150*time.Millisecond)
		}
		if err := <-controlDone; err != nil {
			t.Fatalf("Critical stranded behind yielded bulk: %v", err)
		}
		if bytes.Load() != 0 {
			t.Fatal("established overload admitted bulk")
		}
		if err := <-bulkDone; err != nil {
			t.Fatalf("bulk did not recover after latency became idle: %v", err)
		}
		if bytes.Load() != 64 {
			t.Fatalf("bulk bytes=%d", bytes.Load())
		}
	})
}

func TestBulkAcquiresBeforeCapacityEstablished(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		m := &acquisitionCapacity{fakeBandwidth: 7762}
		s.bandwidth = m
		bulk, command := &schedEntry{w: 4, bulk: true}, &schedEntry{w: 4}
		// Control-only traffic can leave a low estimate, even after an idle boundary.
		for range 20 {
			s.offerDeadline(command, 144, 150*time.Millisecond)
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(time.Second)
		s.offerDeadline(command, 144, 150*time.Millisecond)
		done := make(chan struct{})
		result := make(chan error, 1)
		var bytes atomic.Int64
		go func() {
			_, err := s.write(bulk, Normal, make([]byte, 64), func(b []byte) (int, error) { bytes.Add(int64(len(b))); return len(b), nil }, done, func() time.Time { return time.Now().Add(10 * time.Millisecond) })
			result <- err
		}()
		synctest.Wait()
		time.Sleep(20 * time.Millisecond)
		close(done)
		if err := <-result; err != nil {
			t.Fatalf("control-sized estimate froze acquisition: %v", err)
		}
		if bytes.Load() != 64 {
			t.Fatalf("bulk submitted %d bytes", bytes.Load())
		}
	})
}

func TestBulkYieldHonorsCancellationAndDeadline(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		t.Run(map[bool]string{false: "deadline", true: "cancel"}[cancel], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newSched(make(chan struct{}))
				m := &acquisitionCapacity{fakeBandwidth: 7762}
				m.established.Store(true)
				s.bandwidth = m
				bulk, command := &schedEntry{w: 4, bulk: true}, &schedEntry{w: 4}
				s.offerDeadline(command, 144, 150*time.Millisecond)
				done := make(chan struct{})
				result := make(chan error, 1)
				dl := time.Now().Add(10 * time.Millisecond)
				if cancel {
					dl = time.Time{}
				}
				go func() {
					_, err := s.write(bulk, Normal, []byte{1}, func(b []byte) (int, error) { t.Error("overload submitted bytes"); return len(b), nil }, done, func() time.Time { return dl })
					result <- err
				}()
				synctest.Wait()
				time.Sleep(20 * time.Millisecond)
				close(done)
				err := <-result
				if !cancel && !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("deadline ignored: %v", err)
				}
				if cancel && !errors.Is(err, net.ErrClosed) {
					t.Fatalf("cancel ignored: %v", err)
				}
			})
		})
	}
}
