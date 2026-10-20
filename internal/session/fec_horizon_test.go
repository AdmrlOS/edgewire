package session

import (
	"testing"
	"time"
)

func TestMDSReservesBurstRepairHorizon(t *testing.T) {
	c := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 300, OvhPPM: 1000000})
	c.interval = 10 * time.Millisecond
	c.burst = 5
	c.finalUnmet = true
	k, m, _ := c.chooseMDS(256)
	fill := time.Duration(k-1) * c.interval
	repair := time.Duration(m-1) * c.interval
	if fill+repair > 290*time.Millisecond {
		t.Fatalf("k=%d m=%d fill=%v repair=%v exceeds T", k, m, fill, repair)
	}
}
