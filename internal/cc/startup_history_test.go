package cc

import (
	"testing"
	"time"
)

// Exercise real send-time sample marking: low offered control traffic followed
// by idle must not consume STARTUP plateau rounds. A genuinely backlogged,
// stable-rate pipe must still establish full bandwidth afterwards.
func TestStartupControlIdleThenBackloggedPlateau(t *testing.T) {
	var e Estimate
	c := e.Factory(testRTT{}, 1200).(*controller)
	at := time.Unix(1, 0)
	var pn int64
	for range 12 {
		c.OnAppLimited(0)
		pn++
		c.OnPacketSent(at, 0, pn, 80, true)
		c.OnPacketAcked(pn, 80, 80, at.Add(40*time.Millisecond))
		at = at.Add(250 * time.Millisecond)
		if c.isAtFullBandwidth || c.roundsWithoutBandwidthGain != 0 {
			t.Fatalf("control-only traffic established capacity: full=%t rounds=%d", c.isAtFullBandwidth, c.roundsWithoutBandwidthGain)
		}
	}
	at = at.Add(time.Second)
	// Eighty packets per RTT at a fixed 19.2 Mbit/s bottleneck. Each
	// batch is sent with a full modelled pipe, then ACKed at serialization
	// intervals. The packetizer-empty guard must not hide this plateau.
	for round := 0; round < 20 && !c.isAtFullBandwidth; round++ {
		flight := max(c.getTargetCongestionWindow(1), int64(96000))
		c.OnAppLimited(flight)
		first := pn + 1
		for range 80 {
			pn++
			c.OnPacketSent(at, flight, pn, 1200, true)
			flight += 1200
		}
		for n := first; n <= pn; n++ {
			ackAt := at.Add(40*time.Millisecond + time.Duration(n-first)*500*time.Microsecond)
			c.OnPacketAcked(n, 1200, flight, ackAt)
			flight -= 1200
		}
		at = at.Add(80 * time.Millisecond)
	}
	if !c.isAtFullBandwidth || c.mode == bbrModeStartup {
		t.Fatalf("genuine backlogged plateau did not exit STARTUP: mode=%d rounds=%d", c.mode, c.roundsWithoutBandwidthGain)
	}
}
