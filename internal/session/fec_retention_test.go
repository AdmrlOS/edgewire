package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestFECParityBurstUsesGroupBandwidth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 300, OvhPPM: 1000000})
		c.bandwidth = fakeBandwidth(51000)
		for i := 0; i < 20; i++ {
			c.recordData(256)
			time.Sleep(10 * time.Millisecond)
		}
		// 20 sources + 19 repairs at 100/s needs 50 kB/s, not a
		// fictitious 100 repairs/s in addition to every source.
		for i := 0; i < 19; i++ {
			if !c.allowParity(258) {
				t.Fatalf("repair %d rejected for a feasible group", i)
			}
		}
	})
}
