package session

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestRLCStoresIndependentRankOnly(t *testing.T) {
	d := newRLCDecoder(8)
	src := [][]byte{{1, 2}, {3, 4}, {5, 6}}
	for i := 0; i < 12; i++ {
		if err := d.repair(0, 3, 7, rlcRepair(src, 7)); err != nil {
			t.Fatal(err)
		}
	}
	if len(d.eqs) != 1 {
		t.Fatalf("dependent equations retained: rank storage=%d", len(d.eqs))
	}
}

func TestRLCIncrementalRandomWindows(t *testing.T) {
	rng := rand.New(rand.NewSource(19))
	for run := 0; run < 100; run++ {
		d := newRLCDecoder(16)
		src := make([][]byte, 16)
		for i := range src {
			src[i] = make([]byte, 12)
			rng.Read(src[i])
			if rng.Intn(3) != 0 {
				d.source(uint32(i), src[i])
			}
		}
		for seed := uint16(0); seed < 24; seed++ {
			d.repair(0, 16, seed, rlcRepair(src, seed))
		}
		for i, s := range src {
			if !bytes.Equal(d.known[uint32(i)], s) {
				t.Fatalf("run %d source %d", run, i)
			}
		}
		if len(d.eqs) > 16 || len(d.known) > 16 {
			t.Fatal("retention bound")
		}
	}
}
