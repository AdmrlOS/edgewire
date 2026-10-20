package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestLossyControlZeroLossFeedbackDoesNotEraseRecentLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 100, OvhPPM: 500000})
		c.interval = time.Millisecond
		c.feedback(FlowStats{Rx: 100, LostRaw: 10})
		before, _ := c.choose(256)
		time.Sleep(250 * time.Millisecond)
		c.feedback(FlowStats{Rx: 100})
		after, _ := c.choose(256)
		if after > before {
			t.Fatalf("one clean report weakened protection %d -> %d", before, after)
		}
	})
}
