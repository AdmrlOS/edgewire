package session

import (
	"bytes"
	"testing"
	"testing/synctest"
	"time"
)

func TestFECPartialPauseRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _ := newCauchy(4, 3)
		tx := newFECTx(4, c)
		var got []byte
		rx := newFECRx(4, c, 100*time.Millisecond, func(b []byte) { got = append(got, b...) }, func() {}, func(int) {})
		defer rx.close()
		frames := 0
		send := func(b []byte) error {
			frames++
			if frames != 1 {
				rx.frame(b[1:])
			}
			return nil
		}
		tx.control = newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 100, OvhPPM: 1000000})
		tx.control.fixed = FixedFEC{K: 4, M: 3}
		tx.send(7, []byte("aaaaaaaa"), send, func() {})
		tx.send(7, []byte("bbbbbbbb"), send, func() {})
		time.Sleep(25 * time.Millisecond)
		synctest.Wait()
		if !bytes.Equal(got, []byte("aaaaaaaabbbbbbbb")) {
			t.Fatalf("paused partial recovery: %q", got)
		}
		// Resume must not leak synthetic padding or stall behind it.
		tx.send(7, []byte("c"), send, func() {})
		time.Sleep(25 * time.Millisecond)
		synctest.Wait()
		if !bytes.Equal(got, []byte("aaaaaaaabbbbbbbbc")) {
			t.Fatalf("resume: %q", got)
		}
	})
}
