package session

import (
	"bytes"
	"testing"
	"testing/synctest"
	"time"
)

func TestRLCTransportRepairsLostSources(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tx := newFECTx(2, rlcCoder{})
		tx.control = newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 300, OvhPPM: 1000000})
		var got [][]byte
		rx := newFECRx(2, rlcCoder{}, 300*time.Millisecond, func(b []byte) { got = append(got, b) }, func() {}, func(int) {})
		defer rx.close()
		send := func(b []byte) error {
			if b[1] != 0 || b[5] != 3 && b[5] != 7 {
				rx.frame(b[1:])
			}
			return nil
		}
		for i := 0; i < 32; i++ {
			if e := tx.send(7, bytes.Repeat([]byte{byte(i)}, 32), send, func() {}); e != nil {
				t.Fatal(e)
			}
			time.Sleep(time.Millisecond)
		}
		synctest.Wait()
		if len(got) != 32 {
			t.Fatalf("repaired delivery=%d", len(got))
		}
		for i, b := range got {
			if !bytes.Equal(b, bytes.Repeat([]byte{byte(i)}, 32)) {
				t.Fatalf("source %d corrupt", i)
			}
		}
	})
}
