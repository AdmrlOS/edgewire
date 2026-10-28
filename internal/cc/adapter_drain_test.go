package cc

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestAdapterPacingRetainsDrainUntilTarget(t *testing.T) {
	for _, budget := range []time.Duration{0, 2 * time.Millisecond, 20 * time.Millisecond, 100 * time.Millisecond} {
		t.Run(budget.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var e Estimate
				c := e.Factory(testRTT{}, 1200).(*controller)
				c.maxBandwidth.Update(Bandwidth(15_000_000), 0)
				e.sampled.Store(true)
				if budget > 0 {
					e.SetLatencyBudget(budget)
				}
				c.syncLatency()
				c.minRtt = 230 * time.Millisecond
				c.isAtFullBandwidth = true
				c.mode = bbrModeProbeBw
				c.cycleCurrentOffset = 1
				c.pacingGain = .75
				c.bytesInFlight = c.getTargetCongestionWindow(1) + 30000
				for offset := 2; offset <= 3; offset++ {
					c.lastCycleStart = time.Now().Add(-231 * time.Millisecond)
					c.updateGainCyclePhase(time.Now(), c.bytesInFlight, false)
					if c.cycleCurrentOffset != offset || c.pacingGain != .75 {
						t.Fatalf("did not exercise drain hold: offset=%d gain=%f", c.cycleCurrentOffset, c.pacingGain)
					}
					c.calculatePacingRate(0)
					gain := .75
					if budget > 0 {
						gain = 1 - min(.25, float64(e.activeLatencyBudget())/float64(c.minRtt))
					}
					want := uint64(float64(c.bandwidthEstimate()/8) * gain)
					if got := c.PacingRate(); got != want {
						t.Fatalf("held drain exported %d, want %d; offset=%d", got, want, offset)
					}
				}
				c.bytesInFlight = c.getTargetCongestionWindow(1)
				c.updateGainCyclePhase(time.Now(), c.bytesInFlight, false)
				c.calculatePacingRate(0)
				if c.pacingGain != 1 || c.PacingRate() != uint64(c.bandwidthEstimate()/8) {
					t.Fatal("drain did not resume neutral pacing at target")
				}
			})
		})
	}
}
