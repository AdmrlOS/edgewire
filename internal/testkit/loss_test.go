package testkit

import (
	"math"
	"testing"
	"time"
)

func TestLossModelStationary(t *testing.T) {
	for _, burst := range []float64{1, 3} {
		m, err := NewLossModel(.18, burst, 42)
		if err != nil {
			t.Fatal(err)
		}
		lost, runs := 0, 0
		prev := false
		for i := 0; i < 1000000; i++ {
			drop := m.Drop()
			if drop {
				lost++
				if !prev {
					runs++
				}
			}
			prev = drop
		}
		if math.Abs(float64(lost)/1e6-.18) > .003 {
			t.Fatal(lost)
		}
		wantBurst := burst
		if burst == 1 {
			wantBurst = 1 / (1 - .18)
		}
		if math.Abs(float64(lost)/float64(runs)-wantBurst) > .04 {
			t.Fatal(lost, runs)
		}
	}
	for _, p := range []float64{-1, 1, 2} {
		if _, err := NewLossModel(p, 3, 42); err == nil {
			t.Fatal(p)
		}
	}
}
func TestLinkProfiles(t *testing.T) {
	p := LossProfiles()
	if len(p) != 16 {
		t.Fatal(len(p))
	}
	for _, p := range p {
		if p.RTT < 40*time.Millisecond || p.Jitter < 0 {
			t.Fatal(p)
		}
	}
}
