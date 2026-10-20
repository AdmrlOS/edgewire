package cc

import (
	"testing"
	"time"
)

func TestSmallDatagramsEstablishBandwidth(t *testing.T) {
	var e Estimate
	c := e.Factory(testRTT{}, 1200)
	at := time.Now()
	for n := int64(1); n <= 200; n++ {
		c.OnPacketSent(at, 0, n, 300, true)
		c.OnPacketAcked(n, 300, 300, at.Add(40*time.Millisecond))
		at = at.Add(time.Millisecond)
	}
	if _, ok := e.AvailableBandwidth(); !ok {
		t.Fatal("256-byte payload traffic never establishes admission model")
	}
}
