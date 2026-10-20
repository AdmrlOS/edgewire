package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestFECFirstSourceProtected(t *testing.T) {
	c := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 300, OvhPPM: 1000000})
	c.recordData(256)
	k, m, _ := c.chooseMDS(256)
	if k == 0 || m == 0 {
		t.Fatalf("first source unprotected: %d/%d", k, m)
	}
}

func TestFECFirstReportAttack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 300, OvhPPM: 1000000})
		c.feedback(FlowStats{Observed: 100, Rx: 60, LostRaw: 40, LossRuns: 8})
		if c.p < .4 || c.burst < 5 {
			t.Fatalf("first report slow: p=%g burst=%g", c.p, c.burst)
		}
		// One clean report cannot remove the conservative burst prior.
		time.Sleep(250 * time.Millisecond)
		c.feedback(FlowStats{Observed: 100, Rx: 100})
		if c.off || c.burst < 3 {
			t.Fatalf("premature clean suppression: %+v", c)
		}
	})
}
