package cc

import (
	"testing"
	"time"
)

type testRTT struct{}

func (testRTT) MinRTT() time.Duration        { return 40 * time.Millisecond }
func (testRTT) LatestRTT() time.Duration     { return 40 * time.Millisecond }
func (testRTT) SmoothedRTT() time.Duration   { return 40 * time.Millisecond }
func (testRTT) MeanDeviation() time.Duration { return time.Millisecond }

func TestFactoryCallbacks(t *testing.T) {
	var estimate Estimate
	c := estimate.Factory(testRTT{}, 1200)
	now := time.Now()
	for i := int64(1); i <= 200; i++ {
		c.OnPacketSent(now, 0, i, 1200, true)
		c.OnPacketAcked(i, 1200, 1200, now.Add(40*time.Millisecond))
		now = now.Add(10 * time.Millisecond)
	}
	rate, ok := estimate.AvailableBandwidth()
	if !ok || rate <= 0 || c.PacingRate() == 0 {
		t.Fatalf("missing model: %d %v", rate, ok)
	}
	c.OnPacketSent(now, 0, 101, 1200, true)
	c.OnCongestionEvent(101, 1200, 1200)
	c.OnSpuriousLoss(101)
	c.OnRetransmissionTimeout(true)
	c.OnAppLimited(0)
	c.SetMaxDatagramSize(1400)
	if !c.CanSend(0) || c.GetCongestionWindow() < 4*1400 {
		t.Fatal("invalid window")
	}
}
