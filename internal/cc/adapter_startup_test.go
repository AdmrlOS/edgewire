package cc

import (
	"testing"
	"time"
)

// The adapter's sampled-estimate clamp must not limit STARTUP to the same
// 25% growth that BBR requires to recognize another acquisition round.
func TestAdapterPreservesStartupAcquisitionGain(t *testing.T) {
	for _, budget := range []time.Duration{0, 2 * time.Millisecond, 20 * time.Millisecond} {
		t.Run(budget.String(), func(t *testing.T) {
			var e Estimate
			c := e.Factory(testRTT{}, 1200).(*controller)
			c.minRtt = 230 * time.Millisecond
			if budget > 0 {
				e.SetLatencyBudget(budget)
			}
			e.largeACKs.Store(128)
			e.sampled.Store(true)
			c.pacingRate = 1
			for round, bw := range []Bandwidth{800_000, 1_200_000, 1_800_000} {
				c.maxBandwidth.Update(bw, roundTripCount(round))
				c.checkIfFullBandwidthReached(&sendTimeState{})
				c.calculatePacingRate(0)
				want := uint64(c.bbrSender.PacingRate() / 8)
				if got := c.PacingRate(); got != want {
					t.Fatalf("STARTUP round %d adapter rate %d, want controller acquisition rate %d", round, got, want)
				}
				if c.isAtFullBandwidth || c.roundsWithoutBandwidthGain != 0 {
					t.Fatal("growing acquisition marked full")
				}
			}
		})
	}
}
