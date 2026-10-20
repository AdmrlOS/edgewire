package session

import (
	"math"
	"testing"
)

func TestBurstResidualIndependentLimit(t *testing.T) {
	for _, km := range [][2]int{{3, 1}, {14, 7}, {32, 16}} {
		k, m := km[0], km[1]
		if a, b := burstResidual(.18, 1/(1-.18), k, m), mdsResidual(.18, k, m); math.Abs(a-b) > 1e-12 {
			t.Fatal(a, b)
		}
	}
	if burstResidual(.18, 3, 14, 7) <= mdsResidual(.18, 14, 7) {
		t.Fatal("burst must cost more")
	}
}
