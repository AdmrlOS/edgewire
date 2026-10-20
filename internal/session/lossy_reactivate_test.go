package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestLossyReactivatesOnFirstLossReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 40, OvhPPM: 500000})
		c.interval = time.Millisecond
		c.feedback(FlowStats{Rx: 100})
		time.Sleep(5 * time.Second)
		c.feedback(FlowStats{Rx: 100})
		if k, _ := c.choose(256); k != 0 {
			t.Fatal("not switched off")
		}
		time.Sleep(250 * time.Millisecond)
		c.feedback(FlowStats{Rx: 100, LostRaw: 1})
		if k, _ := c.choose(256); k == 0 {
			t.Fatal("loss must reactivate within one feedback interval")
		}
	})
}
