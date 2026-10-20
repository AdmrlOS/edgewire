package session

import (
	"bytes"
	"testing"
	"time"
)

func TestCauchyFECWireRepairsMultiple(t *testing.T) {
	c, _ := newCauchy(4, 3)
	tx := newFECTx(4, c)
	var frames [][]byte
	for i := 0; i < 4; i++ {
		if err := tx.send(37, []byte{byte(i)}, func(b []byte) error { frames = append(frames, append([]byte(nil), b...)); return nil }, func() {}); err != nil {
			t.Fatal(err)
		}
	}
	if len(frames) != 7 || frames[0][8] != 3 {
		t.Fatalf("wire %x", frames)
	}
	var got []byte
	rx := newFECRx(4, c, time.Second, func(b []byte) { got = append(got, b...) }, func() {}, func(int) {})
	defer rx.close()
	for i, b := range frames {
		if i == 0 || i == 2 || i == 5 {
			continue
		}
		rx.frame(b[1:])
	}
	if !bytes.Equal(got, []byte{0, 1, 2, 3}) {
		t.Fatal(got)
	}
}
