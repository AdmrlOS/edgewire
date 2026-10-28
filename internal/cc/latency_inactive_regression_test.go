package cc

import (
	"os"
	"testing"
	"time"
)

var inactiveBudgetSink time.Duration

func TestLatencyBudgetLeaseStates(t *testing.T) {
	var e Estimate
	if got := e.activeLatencyBudget(); got != 0 {
		t.Fatalf("unused estimate: %v", got)
	}
	e.SetLatencyBudget(time.Millisecond)
	if got := e.activeLatencyBudget(); got != 2*time.Millisecond {
		t.Fatalf("minimum lease: %v", got)
	}
	e.SetLatencyBudget(time.Second)
	if got := e.activeLatencyBudget(); got != 20*time.Millisecond {
		t.Fatalf("maximum lease: %v", got)
	}
	e.latencyUntil.Store(time.Now().Add(-time.Second).UnixNano())
	if got := e.activeLatencyBudget(); got != 0 {
		t.Fatalf("expired lease: %v", got)
	}
}

// Opt-in performance regression: an unused lease must not read the wall clock
// on every send, ACK, CanSend and pacing callback.
func TestUnusedLatencyBudgetFastPath(t *testing.T) {
	if os.Getenv("EW_PERF_REGRESSION") != "1" {
		t.Skip("set EW_PERF_REGRESSION=1 for relative clock-cost regression")
	}
	var unused, expired Estimate
	expired.latencyUntil.Store(1)
	measure := func(e *Estimate) time.Duration {
		const n = 2000000
		start := time.Now()
		var sum time.Duration
		for i := 0; i < n; i++ {
			sum += e.activeLatencyBudget()
		}
		inactiveBudgetSink = sum
		return time.Since(start)
	}
	_ = measure(&unused)
	inactive, clock := measure(&unused), measure(&expired)
	t.Logf("unused=%v expired-clock=%v ratio=%.3f", inactive, clock, float64(inactive)/float64(clock))
	if inactive*5 >= clock*2 {
		t.Fatalf("unused budget still pays clock cost: unused=%v expired=%v", inactive, clock)
	}
}
