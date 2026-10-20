package session

import "testing"

func TestLossyFinalizedPositionCountersAcrossReports(t *testing.T) {
	c, _ := newCauchy(2, 2)
	rx := newFECRx(2, c, 0, func([]byte) {}, func() {}, func(int) {})
	defer rx.close()
	// Source 1 arrives, revealing missing 0. Arrival and finalization differ.
	rx.frame([]byte{0, 0, 0, 0, 0, 1, 2, 2, 'b'})
	if rx.stats.Observed != 0 {
		t.Fatal("arrival is not finalized position")
	}
	rx.stats = FlowStats{}
	par, _ := c.Encode([][]byte{shard([]byte{'a'}), shard([]byte{'b'})})
	rx.frame(append([]byte{1, 0, 0, 0, 0, 0, 2, 2}, par[0]...))
	if rx.stats.Observed != 2 || rx.stats.LostRaw != 1 || rx.stats.LossRuns != 1 {
		t.Fatalf("window=%+v", rx.stats)
	}
}
