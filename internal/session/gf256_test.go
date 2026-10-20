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
