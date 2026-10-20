package session

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// TestFECFeasibility reports ideal MDS block-code limits, not a universal
// converse for sliding/overlapping codes or feedback-based retransmission.
func TestFECFeasibility(t *testing.T) {
	if os.Getenv("EW_FEC_FEASIBILITY") == "" {
		t.Skip("EW_FEC_FEASIBILITY=1")
	}
	f, err := os.Create(os.Getenv("EW_FEC_FEASIBILITY"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, rate := range []int{100, 1000} {
		for _, size := range []int{256, 1100} {
			for _, p := range []float64{.05, .10, .18} {
				for _, burst := range []float64{1, 3, 5} {
					maxK := min(64, 1+int((290*time.Millisecond)/(time.Second/time.Duration(rate))))
					best, bk, bm := 1.0, 0, 0
					for k := 2; k <= maxK; k++ {
						m := min(64, k*size/(size+2))
						r := mdsResidual(p, k, m)
						if burst > 1 {
							r = burstResidual(p, burst, k, m)
						}
						if r < best {
							best, bk, bm = r, k, m
						}
					}
					if err := enc.Encode(map[string]any{"rate": rate, "size": size, "loss": p, "burst": burst, "k": bk, "m": bm, "residual": best, "block_budget_feasible": best <= .001}); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
}
