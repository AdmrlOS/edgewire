package cc

import (
	"testing"
	"time"
)

func TestControlHandshakeDoesNotSetAdmissionCapacity(t *testing.T) {
	var e Estimate
	c := e.Factory(testRTT{}, 1200)
	at := time.Now()
	c.OnPacketSent(at, 0, 1, 100, true)
	c.OnPacketAcked(1, 100, 100, at.Add(40*time.Millisecond))
	if _, ok := e.AvailableBandwidth(); ok {
		t.Fatal("small control sample locks out data bootstrap")
	}
}
