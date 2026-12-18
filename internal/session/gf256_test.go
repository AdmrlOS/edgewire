package session

import "testing"

func TestGF256Field(t *testing.T) {
	for a := 1; a < 256; a++ {
		if gfMul(byte(a), gfInv(byte(a))) != 1 {
			t.Fatalf("inverse %d", a)
		}
		for b := 0; b < 256; b++ {
			if gfMul(byte(a), byte(b)) != gfMul(byte(b), byte(a)) {
				t.Fatal("commutativity")
			}
			for _, c := range []byte{0, 1, 27, 255} {
				if gfMul(byte(a), byte(b)^c) != gfMul(byte(a), byte(b))^gfMul(byte(a), c) {
					t.Fatal("distributivity")
				}
			}
		}
	}
	if gfMul(0x80, 2) != 0x1d {
		t.Fatal("polynomial must be 0x11d")
	}
}

func TestGF256TableMatchesLogExp(t *testing.T) {
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			want := byte(0)
			if a != 0 && b != 0 {
				want = gfExp[gfLog[a]+gfLog[b]]
			}
			if got := gfMul(byte(a), byte(b)); got != want {
				t.Fatalf("%d*%d=%d want %d", a, b, got, want)
			}
		}
	}
}

func TestGF256SliceOps(t *testing.T) {
	src := make([]byte, 257)
	for i := range src {
		src[i] = byte(i*7 + 3)
	}
	for c := 0; c < 256; c++ {
		dst := make([]byte, len(src)+3)
		for i := range dst {
			dst[i] = byte(i * 13)
		}
		want := append([]byte(nil), dst...)
		for i, b := range src {
			want[i] ^= gfMul(byte(c), b)
		}
		gfMulAdd(dst, src, byte(c))
		if string(dst) != string(want) {
			t.Fatalf("gfMulAdd c=%d", c)
		}
		v := append([]byte(nil), src...)
		gfScale(v, byte(c))
		for i, b := range src {
			if v[i] != gfMul(byte(c), b) {
				t.Fatalf("gfScale c=%d i=%d", c, i)
			}
		}
	}
}
