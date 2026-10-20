package session

import (
	"bytes"
	"testing"
)

func TestTinyMTVector(t *testing.T) {
	r := newTinyMT(1)
	for _, want := range []uint32{2545341989, 981918433, 3715302833, 2387538352, 3591001365} {
		if got := r.next(); got != want {
			t.Fatalf("%d != %d", got, want)
		}
	}
}
func TestRLCSlidingRecovery(t *testing.T) {
	d := newRLCDecoder(16)
	src := make([][]byte, 16)
	for i := range src {
		src[i] = []byte{byte(i), byte(i + 1)}
		if i != 3 && i != 7 {
			d.source(uint32(i), src[i])
		}
	}
	for seed := uint16(1); seed < 8; seed++ {
		repair := rlcRepair(src, seed)
		if err := d.repair(0, 16, seed, repair); err != nil {
			t.Fatal(err)
		}
	}
	for i := range src {
		if !bytes.Equal(d.known[uint32(i)], src[i]) {
			t.Fatal("unrecovered", i)
		}
	}
	d.source(100, []byte{1, 2})
	if len(d.known) > 16 || len(d.eqs) > 32 {
		t.Fatal("unbounded")
	}
	if err := d.repair(0, 65, 1, []byte{0}); err == nil {
		t.Fatal("unbounded window accepted")
	}
}
