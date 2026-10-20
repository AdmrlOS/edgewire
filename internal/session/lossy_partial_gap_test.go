package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestLossyGapTimerNotExtendedByPartialFill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var got []string
		r := newFECRx(4, xorCoder{}, 20*time.Millisecond, func(b []byte) { got = append(got, string(b)) }, func() {}, func(int) {})
		defer r.close()
		r.frame(fec2(0, 0, 3, 4, "d"))
		time.Sleep(15 * time.Millisecond)
		r.frame(fec2(0, 0, 0, 4, "a"))
		time.Sleep(5 * time.Millisecond)
		synctest.Wait()
		if len(got) != 2 {
			t.Fatalf("first evidence lost when head advanced: %q", got)
		}
	})
}
