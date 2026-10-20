package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestLossEstimatorAttackDecayAndPositionWindows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 300, OvhPPM: 1000000})
		c.feedback(FlowStats{Rx: 100, Observed: 100})
		time.Sleep(250 * time.Millisecond)
		c.feedback(FlowStats{Rx: 1000, Observed: 100, LostRaw: 18, LossRuns: 6, MaxBurst: 4})
		if c.p != .18 || c.burst != 3 {
			t.Fatalf("first report attack p=%v burst=%v", c.p, c.burst)
		}
		t.Logf("loss-step reaction=%s", 250*time.Millisecond)
		c.feedback(FlowStats{Observed: 100, LostRaw: 2, LossRuns: 2})
		if c.p <= .02 || c.p >= .18 || c.burst >= 3 || c.burst <= 1 {
			t.Fatalf("slow decay p=%v burst=%v", c.p, c.burst)
		}
	})
}

func TestLossEstimatorEmptyReportDoesNotStartCleanPeriod(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newLossyControl(FlowOpen{})
		c.feedback(FlowStats{Rx: 90, LostRaw: 10})
		for i := 0; i < 24; i++ {
			time.Sleep(250 * time.Millisecond)
			c.feedback(FlowStats{})
		}
		if c.off {
			t.Fatal("idle is not measured zero loss")
		}
	})
}
