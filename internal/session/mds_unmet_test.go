package session

import (
	"testing"
	"time"
)

func TestMDSMeasuredBudgetUnmet(t *testing.T) {
	c := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 300, OvhPPM: 1000000})
	c.interval = time.Millisecond
	c.feedback(FlowStats{Rx: 1000, LostRaw: 10, LostFinal: 5})
	_, _, unmet := c.chooseMDS(256)
	if !unmet {
		t.Fatal("measured violation hidden by model")
	}
}
