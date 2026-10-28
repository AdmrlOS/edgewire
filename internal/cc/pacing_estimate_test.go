package cc

import (
	"testing"
)

func TestPacingRateTracksCurrentEstimate(t *testing.T) {
	var e Estimate
	c := e.Factory(testRTT{}, 1200).(*controller)
	c.maxBandwidth.Update(Bandwidth(8_000_000), 1)
	e.sampled.Store(true)
	c.mode = bbrModeProbeBw
	c.isAtFullBandwidth = true
	c.pacingRate = Bandwidth(80_000_000) // retained rate after app-limited samples
	if got := c.PacingRate(); got > 1_250_000 {
		t.Fatalf("pacer %d exceeds bounded probe of current 1000000 estimate", got)
	}
	var sum uint64
	for _, gain := range pacingGain {
		c.pacingGain = gain
		c.calculatePacingRate(0)
		sum += c.PacingRate()
	}
	if sum/uint64(len(pacingGain)) != 1_000_000 {
		t.Fatal("steady gain cycle does not average estimate", sum)
	}
}
