package cc

import (
	"testing"
	"time"
)

func TestIndividualLossCallbacksRetainOutstandingSamples(t *testing.T) {
	var e Estimate
	c := e.Factory(testRTT{}, 1200).(*controller)
	at := time.Now()
	for n := int64(1); n <= 8; n++ {
		c.OnPacketSent(at, (n-1)*1200, n, 1200, true)
	}
	c.OnCongestionEvent(8, 1200, 9600)
	c.OnPacketAcked(1, 1200, 8400, at.Add(40*time.Millisecond))
	if c.sampler.TotalBytesAcked() != 1200 {
		t.Fatalf("outstanding sample discarded: acked=%d", c.sampler.TotalBytesAcked())
	}
}
