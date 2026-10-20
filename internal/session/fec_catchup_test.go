package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestFECGroupHorizonSurvivesPacedCatchup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 300, OvhPPM: 1000000})
		for i := 0; i < 60; i++ {
			c.recordData(256)
			time.Sleep(10 * time.Millisecond)
		}
		// Sender pacing a repair burst delays source calls; the app catches up.
		time.Sleep(100 * time.Millisecond)
		for i := 0; i < 10; i++ {
			c.recordData(256)
		}
		k, _, _ := c.chooseMDS(256)
		if k > 31 {
			t.Fatalf("k=%d exceeds the measured source horizon", k)
		}
	})
}
