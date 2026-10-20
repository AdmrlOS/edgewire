package session

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestCauchyErasurePatterns(t *testing.T) {
	rng := rand.New(rand.NewSource(8681))
	for _, km := range [][2]int{{2, 2}, {10, 8}, {20, 12}, {32, 16}, {64, 64}} {
		k, m := km[0], km[1]
		c, err := newCauchy(k, m)
		if err != nil {
			t.Fatal(err)
		}
		original := make([][]byte, k)
		for i := range original {
			original[i] = make([]byte, 66)
			rng.Read(original[i])
		}
		parity, err := c.Encode(original)
		if err != nil {
			t.Fatal(err)
		}
		for trial := 0; trial < 100; trial++ {
			data := append([][]byte(nil), original...)
			p := append([][]byte(nil), parity...)
			perm := rng.Perm(k + m)
			for _, i := range perm[:1+trial%m] {
				if i < k {
					data[i] = nil
				} else {
					p[i-k] = nil
				}
			}
			if err := c.Reconstruct(data, p); err != nil {
				t.Fatalf("%v trial %d: %v", km, trial, err)
			}
			for i := range data {
				if !bytes.Equal(data[i], original[i]) {
					t.Fatalf("%v shard %d", km, i)
				}
			}
		}
	}
}
func TestCauchyRejectsInvalid(t *testing.T) {
	for _, km := range [][2]int{{0, 1}, {1, 0}, {65, 1}, {1, 65}} {
		if _, err := newCauchy(km[0], km[1]); err == nil {
			t.Fatal(km)
		}
	}
	c, _ := newCauchy(2, 2)
	if _, err := c.Encode([][]byte{{1}, {1, 2}}); err == nil {
		t.Fatal("unequal")
	}
	if err := c.Reconstruct([][]byte{nil, nil}, [][]byte{{1}, nil}); err != ErrUnrecoverable {
		t.Fatal(err)
	}
}
func FuzzCauchyReconstruct(f *testing.F) {
	f.Add([]byte{10, 8, 1, 2, 3, 4})
	f.Fuzz(func(t *testing.T, seed []byte) {
		if len(seed) < 2 {
			return
		}
		k, m := 1+int(seed[0])%64, 1+int(seed[1])%64
		c, _ := newCauchy(k, m)
		src := make([][]byte, k)
		for i := range src {
			src[i] = []byte{byte(i), byte(i * 7), seed[0], seed[1]}
		}
		p, _ := c.Encode(src)
		d := append([][]byte(nil), src...)
		lost := map[int]bool{}
		for _, b := range seed[2:] {
			if len(lost) == m {
				break
			}
			idx := int(b) % (k + m)
			lost[idx] = true
		}
		for idx := range lost {
			if idx < k {
				d[idx] = nil
			} else {
				p[idx-k] = nil
			}
		}
		if err := c.Reconstruct(d, p); err != nil {
			t.Fatal(err)
		}
		for i := range d {
			if !bytes.Equal(d[i], src[i]) {
				t.Fatal(i)
			}
		}
	})
}
