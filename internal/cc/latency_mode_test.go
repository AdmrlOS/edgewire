package cc

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestLatencyModeBoundsProbeAndWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var e Estimate
		c := e.Factory(testRTT{}, 1200).(*controller)
		mode, ok := any(&e).(interface{ SetLatencyBudget(time.Duration) })
		if !ok {
			t.Fatal("missing connection latency budget")
		}
		c.maxBandwidth.Update(Bandwidth(8_000_000), 0)
		e.sampled.Store(true)
		c.minRtt = 40 * time.Millisecond
		c.congestionWindow = 800000
		c.mode = bbrModeProbeBw
		c.isAtFullBandwidth = true
		c.cycleCurrentOffset = 0
		c.pacingGain = 1.25
		c.pacingRate = 10_000_000
		mode.SetLatencyBudget(2 * time.Millisecond)
		c.OnPacketSent(time.Now(), 0, 1, 1200, true)
		if got := c.GetCongestionWindow(); got != 42000 {
			t.Fatalf("latency cwnd %d, want 42000", got)
		}
		if c.CanSend(42000) {
			t.Fatal("CanSend bypasses latency window")
		}
		if got := c.PacingRate(); got > 1_050_000 {
			t.Fatalf("probe pacing %d exceeds slack-derived gain", got)
		}
		c.lastCycleStart = time.Now().Add(-50 * time.Millisecond)
		c.updateGainCyclePhase(time.Now(), 40000, false)
		if c.cycleCurrentOffset != 1 {
			t.Fatal("probe is stuck waiting for unreachable 1.25 BDP")
		}
		c.mode = bbrModeProbeRtt
		if got := c.GetCongestionWindow(); got != 20000 {
			t.Fatalf("ProbeRTT window %d, want half BDP", got)
		}
		time.Sleep(151 * time.Millisecond)
		if got := c.GetCongestionWindow(); got != c.bbrSender.GetCongestionWindow() {
			t.Fatal("expired lease changes baseline BBR")
		}
	})
}
