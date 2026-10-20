package session

import (
	"testing"
	"time"
)

func TestMDSUsesHeadroomWhenObservedBudgetUnmet(t *testing.T) {
	c := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 300, OvhPPM: 1000000})
	c.p, c.burst, c.interval = .05, 1, time.Millisecond
	k, m, _ := c.chooseMDS(256)
	before := mdsResidual(c.p, k, m)
	c.finalUnmet = true
	k, m, unmet := c.chooseMDS(256)
	if !unmet || mdsResidual(c.p, k, m) >= before {
		t.Fatalf("no stronger protection after residual failure: k=%d m=%d unmet=%v", k, m, unmet)
	}
	if float64(m*258) > float64(k*256) {
		t.Fatal("overhead exceeded")
	}
	if m != k*256/258 {
		t.Fatalf("observed failure leaves repair credit unused: k=%d m=%d", k, m)
	}
}
