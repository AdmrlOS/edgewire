package session

import (
	"encoding/binary"
	"testing"
	"time"
)

// FuzzRLCDecoder exercises malformed, reordered, duplicate and wraparound
// equations with unequal symbol lengths. State must remain bounded.
func FuzzRLCDecoder(f *testing.F) {
	f.Add([]byte{0, 0, 1, 2, 3, 1, 4, 5, 6})
	f.Add([]byte{255, 255, 255, 255, 64, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4096 {
			b = b[:4096]
		}
		d := newRLCDecoder(64)
		for len(b) >= 7 {
			id := binary.BigEndian.Uint32(b)
			n := int(b[4])
			ln := min(int(b[5]), len(b)-7)
			seed := uint16(b[6])
			body := b[7 : 7+ln]
			if n == 0 {
				d.source(id, body)
			} else {
				_ = d.repair(id, n, seed, body)
			}
			if len(d.known) > 64 || len(d.eqs) > 128 {
				t.Fatal("unbounded decoder")
			}
			b = b[7+ln:]
		}
	})
}

// FuzzFECPartialClose keeps one receiver across a sequence of hostile frames,
// so conflicting close counts and mixed-length parity reach retained state.
func FuzzFECPartialClose(f *testing.F) {
	f.Add([]byte{11, 2, 0, 0, 0, 0, 0, 4, 3, 2, 0, 0})
	f.Add([]byte{10, 0, 0, 0, 0, 0, 0, 4, 3, 1, 2})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4096 {
			b = b[:4096]
		}
		c, _ := newCauchy(4, 3)
		r := newFECRx(4, c, time.Hour, func([]byte) {}, func() {}, func(int) {})
		defer r.close()
		for len(b) > 0 {
			n := min(int(b[0]), len(b)-1)
			r.frame(b[1 : 1+n])
			b = b[1+n:]
		}
	})
}
