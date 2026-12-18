package session

import (
	"math/rand"
	"strconv"
	"testing"
)

func benchShards(n, size int) [][]byte {
	r := rand.New(rand.NewSource(1))
	out := make([][]byte, n)
	for i := range out {
		out[i] = make([]byte, size)
		r.Read(out[i])
	}
	return out
}

func BenchmarkCauchyEncode(b *testing.B) {
	for _, size := range []int{256, 1200} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			c, _ := newCauchy(10, 4)
			data := benchShards(10, size)
			b.SetBytes(int64(10 * size))
			b.ReportAllocs()
			for b.Loop() {
				_, _ = c.Encode(data)
			}
		})
	}
}

func BenchmarkCauchyReconstruct(b *testing.B) {
	c, _ := newCauchy(10, 4)
	data := benchShards(10, 1200)
	parity, _ := c.Encode(data)
	b.SetBytes(10 * 1200)
	b.ReportAllocs()
	for b.Loop() {
		d := append([][]byte(nil), data...)
		d[1], d[4], d[7], d[9] = nil, nil, nil, nil
		if err := c.Reconstruct(d, parity); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRLCRepair(b *testing.B) {
	src := benchShards(16, 1200)
	b.SetBytes(16 * 1200)
	b.ReportAllocs()
	for b.Loop() {
		_ = rlcRepair(src, 7)
	}
}
