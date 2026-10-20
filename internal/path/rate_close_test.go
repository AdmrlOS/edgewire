package path

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Deliberately accepts writes after Close: RateConn must enforce its own
// admission boundary rather than depend on the wrapped path rejecting them.
type rateClosePath struct {
	PathConn
	writes  atomic.Int32
	closes  atomic.Int32
	entered chan struct{}
	release chan struct{}
}

func (p *rateClosePath) WriteTo(b []byte, _ net.Addr) (int, error) {
	p.writes.Add(1)
	if p.entered != nil {
		close(p.entered)
		<-p.release
	}
	return len(b), nil
}
func (p *rateClosePath) Close() error { p.closes.Add(1); return nil }

func TestRateRejectsCreditAfterClose(t *testing.T) {
	for _, size := range []int{0, 1, 16384, 32769} {
		p := &rateClosePath{}
		r := NewRate(p, 1).(*RateConn)
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		credit := r.tokens
		n, err := r.WriteTo(make([]byte, size), nil)
		if n != 0 || !errors.Is(err, net.ErrClosed) {
			t.Fatalf("size=%d: write after close: n=%d err=%v", size, n, err)
		}
		if p.writes.Load() != 0 || r.tokens != credit {
			t.Fatalf("closed write forwarded or consumed credit: size=%d", size)
		}
	}
}

func TestRateCloseWakesWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &rateClosePath{}
		r := NewRate(p, 1).(*RateConn)
		r.tokens = 0
		results := make(chan error, 8)
		for i := 0; i < cap(results); i++ {
			go func() { _, err := r.WriteTo(make([]byte, 16384), nil); results <- err }()
		}
		synctest.Wait() // Every writer is parked on the actual token timer.
		r.Close()
		synctest.Wait()
		for i := 0; i < cap(results); i++ {
			select {
			case err := <-results:
				if !errors.Is(err, net.ErrClosed) {
					t.Fatal(err)
				}
			default:
				t.Fatal("Close left a token waiter blocked")
			}
		}
		// Both the timer and Done may be ready: closure must win admission even
		// after enough virtual time passes to refill the entire bucket.
		time.Sleep(time.Second)
		credit := r.tokens
		if n, err := r.WriteTo([]byte("late"), nil); n != 0 || !errors.Is(err, net.ErrClosed) {
			t.Fatalf("refilled closed write: %d %v", n, err)
		}
		if p.writes.Load() != 0 || r.tokens != credit {
			t.Fatal("closed waiter forwarded or consumed credit")
		}
	})
}

func TestRateCloseDoesNotJoinAdmittedWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &rateClosePath{entered: make(chan struct{}), release: make(chan struct{})}
		r := NewRate(p, 1).(*RateConn)
		result := make(chan int, 1)
		go func() {
			n, err := r.WriteTo([]byte("accepted"), nil)
			if err != nil {
				t.Error(err)
			}
			result <- n
		}()
		<-p.entered // Write was admitted before closure and is in the socket.
		var closes sync.WaitGroup
		for i := 0; i < 8; i++ {
			closes.Add(1)
			go func() { defer closes.Done(); r.Close() }()
		}
		closes.Wait() // Must not wait for the socket write or panic on double close.
		if n, err := r.WriteTo([]byte("late"), nil); n != 0 || !errors.Is(err, net.ErrClosed) {
			t.Errorf("late write: %d %v", n, err)
		}
		close(p.release)
		if n := <-result; n != len("accepted") {
			t.Errorf("admitted write lost result: %d", n)
		}
		if p.writes.Load() != 1 {
			t.Errorf("forwarded %d writes", p.writes.Load())
		}
	})
}
