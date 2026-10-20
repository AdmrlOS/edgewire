package session

import (
	"testing"
	"time"
)

func TestLossyBurstFeedback(t *testing.T) {
	c := newLossyControl(FlowOpen{})
	c.feedback(FlowStats{Rx: 82, LostRaw: 18, LossRuns: 6, MaxBurst: 5})
	if c.burst != 3 {
		t.Fatal(c.burst)
	}
}
func TestFECRawBurstStats(t *testing.T) {
	c, _ := newCauchy(4, 3)
	tx := newFECTx(4, c)
	var frames [][]byte
	for i := 0; i < 4; i++ {
		tx.send(1, []byte{byte(i)}, func(b []byte) error { frames = append(frames, b); return nil }, func() {})
	}
	rx := newFECRx(4, c, time.Second, func([]byte) {}, func() {}, func(int) {})
	defer rx.close()
	for i, b := range frames {
		if i == 1 || i == 2 {
			continue
		}
		rx.frame(b[1:])
	}
	if rx.stats.LostRaw != 2 || rx.stats.LossRuns != 1 || rx.stats.MaxBurst != 2 {
		t.Fatal(rx.stats)
	}
}
