package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestFECBurstRepairsSpreadInTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _ := newCauchy(4, 3)
		tx := newFECTx(4, c)
		tx.control = newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 300, OvhPPM: 1000000})
		tx.control.fixed = FixedFEC{K: 4, M: 3}
		var repairs []time.Time
		send := func(b []byte) error {
			if b[1] == 1 {
				repairs = append(repairs, time.Now())
			}
			return nil
		}
		for i := 0; i < 4; i++ {
			tx.send(7, make([]byte, 256), send, func() {})
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(150 * time.Millisecond)
		synctest.Wait()
		if len(repairs) != 3 {
			t.Fatalf("repairs=%d", len(repairs))
		}
		if repairs[2].Sub(repairs[0]) < 20*time.Millisecond {
			t.Fatalf("bursty repairs emitted together: %v", repairs)
		}
	})
}
