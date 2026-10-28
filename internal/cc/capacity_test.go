package cc

import (
	"testing"
	"time"
)

func TestCapacityIsMaxFilterNotDrainPacing(t *testing.T) {
	var e Estimate
	c := e.Factory(testRTT{}, 1200).(*controller)
	c.maxBandwidth.Update(Bandwidth(20_000_000), 1)
	e.sampled.Store(true)
	c.pacingRate = Bandwidth(8_000_000)
	c.publish()
	model, ok := any(&e).(interface {
		Capacity() (int64, time.Duration, bool)
	})
	if !ok {
		t.Fatal("missing independent capacity model")
	}
	rate, _, valid := model.Capacity()
	// Public scheduler capability must expose the model independently of pacing.
	if e.bandwidth.Load() != 2_500_000 {
		t.Fatal("wrong fixture")
	}
	if e.PacingRate() >= 2_500_000 {
		t.Fatal("fixture did not enter drain")
	}
	if !valid || rate != 2_500_000 {
		t.Fatalf("capacity = %d, %v; want max-filter 2500000", rate, valid)
	}
}
