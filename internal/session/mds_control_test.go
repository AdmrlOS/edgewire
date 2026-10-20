package session

import (
	"testing"
	"time"
)

func TestMDSControllerAtEighteenPercent(t *testing.T) {
	c := newLossyControl(FlowOpen{LossPPM: 10000, LatMs: 150, OvhPPM: 1000000})
	c.p = .18
	c.burst = 1 // oracle iid profile, not the conservative unknown-path prior
	c.interval = 10 * time.Millisecond
	k, m, unmet := c.chooseMDS(256)
	if k < 2 || m < 2 || unmet {
		t.Fatalf("%d %d %v", k, m, unmet)
	}
	if float64(m*(256+2))/float64(k*256) > 1 {
		t.Fatal("cap")
	}
	if mdsResidual(.18, k, m) > .01 {
		t.Fatal("target")
	}
	c.open.OvhPPM = 100000
	k, m, unmet = c.chooseMDS(256)
	if !unmet {
		t.Fatalf("infeasible %d %d", k, m)
	}
	c.open.LatMs = 1
	k, m, unmet = c.chooseMDS(256)
	if k != 0 || m != 0 || !unmet {
		t.Fatal(k, m, unmet)
	}
}
func TestCauchyRegistered(t *testing.T) {
	c, err := newCoder("cauchy", 10)
	if err != nil || c.Parity() != 6 {
		t.Fatal(c, err)
	}
}
