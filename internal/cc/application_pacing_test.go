package cc

import (
	"testing"
	"time"
)

func TestApplicationPacingKeepsIdleRTTSampleFresh(t *testing.T) {
	var e Estimate
	c := e.Factory(testRTT{}, 1200).(*controller)
	c.minRtt = 40 * time.Millisecond
	c.minRttTimestamp = time.Now().Add(-time.Minute)
	c.exitingQuiescence = false
	c.lastSentPacket = 1
	c.sampler.OnPacketSent(time.Now().Add(-40*time.Millisecond), 1, 1200, 1200, true)
	e.SetApplicationPaced(true)
	at := time.Now()
	c.OnPacketSent(at, 1200, 2, 1200, true)
	c.OnPacketAcked(1, 1200, 2400, at)
	if c.minRttTimestamp.Before(at) {
		t.Fatal("queue-free SDK-paced sample did not refresh minimum RTT observation")
	}
}
