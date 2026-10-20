package session

import (
	"bytes"
	"testing"
)

func TestRLCRecoversSolvableSubsetWithOtherUnknowns(t *testing.T) {
	d := newRLCDecoder(8)
	a := []byte{2, 3}
	b := []byte{4, 5}
	c := []byte{6, 7}
	if err := d.repair(0, 2, 1, rlcRepair([][]byte{a, b}, 1)); err != nil {
		t.Fatal(err)
	}
	if err := d.repair(2, 1, 2, rlcRepair([][]byte{c}, 2)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.known[2], c) {
		t.Fatal("independent solvable source blocked behind unrelated rank deficiency")
	}
	if err := d.repair(0, 2, 3, rlcRepair([][]byte{a, b}, 3)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.known[0], a) || !bytes.Equal(d.known[1], b) {
		t.Fatal("remaining system not recovered")
	}
}
