package cc

import "testing"

// A temporarily empty packetizer is not evidence of an underfilled pipe.
// Stream writes can refill it after the connection send loop yields.
func TestPacketizerEmptyWithFullPipeDoesNotMarkAppLimited(t *testing.T) {
	var e Estimate
	c := e.Factory(testRTT{}, 1200).(*controller)
	c.maxBandwidth.Update(Bandwidth(100_000_000), 1)
	c.OnAppLimited(c.getTargetCongestionWindow(1))
	if c.sampler.IsAppLimited() {
		t.Fatal("full pipe marked app limited: STARTUP plateau cannot be detected")
	}
	c.OnAppLimited(0)
	if !c.sampler.IsAppLimited() {
		t.Fatal("empty pipe must remain application limited")
	}
}
