package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestLossyGapNotTimedFromEarlierData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var got []string
		r := newFECRx(3, xorCoder{}, 20*time.Millisecond, func(b []byte) { got = append(got, string(b)) }, func() {}, func(int) {})
		defer r.close()
		r.frame(fec2(0, 0, 0, 3, "a"))
		time.Sleep(time.Second)
		r.frame(fec2(0, 0, 2, 3, "c"))
		synctest.Wait()
		r.mu.Lock()
		if len(got) != 1 {
			t.Fatalf("gap expired before T from revealing datagram: %q", got)
		}
		r.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		synctest.Wait()
		if len(got) != 2 {
			t.Fatalf("gap not expired: %q", got)
		}
	})
}
