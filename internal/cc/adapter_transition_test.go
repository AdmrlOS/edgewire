package cc

import (
	"testing"
	"testing/synctest"
	"time"
)

// Exercise the actual state transitions, then a complete normal probing cycle.
func TestAdapterPacingStartupDrainProbe(t *testing.T) {
	for _, budget := range []time.Duration{0, 2 * time.Millisecond, 20 * time.Millisecond} {
		t.Run(budget.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var e Estimate
				c := e.Factory(testRTT{}, 1200).(*controller)
				c.maxBandwidth.Update(Bandwidth(8_000_000), 0)
				c.minRtt = 40 * time.Millisecond
				e.sampled.Store(true)
				if budget > 0 {
					e.SetLatencyBudget(budget)
				}
				c.pacingRate = 1
				c.calculatePacingRate(0)
				if c.PacingRate() != uint64(c.bbrSender.PacingRate()/8) {
					t.Fatal("STARTUP acquisition gain changed")
				}
				c.isAtFullBandwidth = true
				c.bytesInFlight = c.getTargetCongestionWindow(1) + 1200
				c.maybeExitStartupOrDrain(time.Now())
				c.calculatePacingRate(0)
				if c.mode != bbrModeDrain || c.PacingRate() != uint64(c.bbrSender.PacingRate()/8) {
					t.Fatal("DRAIN gain not exported")
				}
				c.bytesInFlight = c.getTargetCongestionWindow(1)
				c.maybeExitStartupOrDrain(time.Now())
				if c.mode != bbrModeProbeBw {
					t.Fatal("did not enter PROBE_BW at target")
				}
				for offset, gain := range pacingGain {
					c.cycleCurrentOffset, c.pacingGain = offset, gain
					c.calculatePacingRate(0)
					wantGain := gain
					if budget > 0 {
						delta := min(.25, float64(budget)/float64(c.minRtt))
						wantGain = 1
						if gain > 1 {
							wantGain += delta
						}
						if gain < 1 {
							wantGain -= delta
						}
					}
					want := uint64(float64(c.bandwidthEstimate()/8) * wantGain)
					if got := c.PacingRate(); got != want {
						t.Fatalf("probe offset %d: rate %d, want %d", offset, got, want)
					}
				}
			})
		})
	}
}
