package session

import "testing"

func TestBurstTable(t *testing.T) {
	got := burstResidualTable(.18, 3, 10, 12)
	for m := 1; m <= 12; m++ {
		want := burstResidual(.18, 3, 10, m)
		if got[m]-want > 1e-12 || want-got[m] > 1e-12 {
			t.Fatal(m, got[m], want)
		}
	}
}
