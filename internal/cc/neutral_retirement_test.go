package cc

import (
	"reflect"
	"testing"
	"time"
)

func TestControllerNeutralRetirementConservation(t *testing.T) {
	var e Estimate
	c := e.Factory(testRTT{}, 1200).(*controller)
	at := time.Unix(100, 0)
	for _, pn := range []int64{1, 2, 3, 4} {
		c.OnPacketSent(at, int64(pn)*1200, pn, 1200, true)
	}
	c.OnPacketAcked(2, 1200, 4800, at.Add(time.Millisecond*10))
	c.OnCongestionEvent(3, 1200, 3600)
	c.OnPacketRetired(3) // normal loss already removed the sample
	c.OnPacketRetired(2) // normal delivery already removed the sample
	c.OnPacketRetired(4)
	c.OnPacketRetired(1)
	c.OnPacketRetired(1)
	if !c.sampler.connectionStateMap.IsEmpty() {
		t.Fatal("live sampler sends remain")
	}
	if c.sampler.TotalBytesSent() != 4800 || c.sampler.TotalBytesAcked() != 1200 || c.sampler.TotalBytesLost() != 1200 || c.sampler.TotalBytesNeutered() != 2400 {
		t.Fatal("sent != acked + lost + neutral")
	}
	// Late loss retains the pre-existing loss-callback byte semantics, but cannot
	// resurrect a retired sample. The transport must not emit this callback.
	state := c.sampler.OnPacketLost(1, 1200)
	if state.isValid || !c.sampler.connectionStateMap.IsEmpty() {
		t.Fatal("late loss resurrected retired snapshot")
	}
	if c.sampler.TotalBytesLost() != 2400 || c.sampler.TotalBytesNeutered() != 2400 {
		t.Fatal("changed legacy late-loss accounting")
	}
}

func TestControllerNeutralRetirement(t *testing.T) {
	var e Estimate
	c := e.Factory(testRTT{}, 1200).(*controller)
	// Use the structural capability so this test also builds against the old fork.
	retirement, ok := any(c).(interface{ OnPacketRetired(int64) })
	if !ok {
		t.Fatal("controller lacks neutral packet retirement")
	}
	at := time.Unix(100, 0)
	for _, pn := range []int64{1, 7, 100} {
		c.OnPacketSent(at, 1200, pn, 1200, true)
	}
	before := *c.bbrSender
	before.sampler = nil
	samplerBefore := *c.sampler
	samplerBefore.connectionStateMap = nil
	beforeEstimate := []int64{e.bandwidth.Load(), int64(e.pacing.Load()), int64(e.largeACKs.Load())}
	for _, pn := range []int64{7, 1, 7, 100, 1000} {
		retirement.OnPacketRetired(pn)
	}
	after := *c.bbrSender
	after.sampler = nil
	samplerAfter := *c.sampler
	samplerAfter.connectionStateMap = nil
	samplerAfter.totalBytesNeutered = samplerBefore.totalBytesNeutered
	if !reflect.DeepEqual(samplerBefore, samplerAfter) {
		t.Fatal("retirement changed sampling state beyond neutral bookkeeping")
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("retirement changed controller policy")
	}
	if got := []int64{e.bandwidth.Load(), int64(e.pacing.Load()), int64(e.largeACKs.Load())}; !reflect.DeepEqual(beforeEstimate, got) {
		t.Fatal("retirement published an estimate")
	}
	if c.sampler.TotalBytesNeutered() != 3600 || c.sampler.TotalBytesAcked() != 0 || c.sampler.TotalBytesLost() != 0 {
		t.Fatalf("wrong counters: neutered=%d acked=%d lost=%d", c.sampler.TotalBytesNeutered(), c.sampler.TotalBytesAcked(), c.sampler.TotalBytesLost())
	}
	if c.sampler.connectionStateMap.GetEntry(1) != nil || c.sampler.connectionStateMap.GetEntry(7) != nil || c.sampler.connectionStateMap.GetEntry(100) != nil {
		t.Fatal("retired sends remain live")
	}
	// A late ACK cannot recover a retired send snapshot or credit delivery.
	c.OnPacketAcked(1, 1200, 0, at.Add(time.Second))
	if c.sampler.TotalBytesAcked() != 0 || c.sampler.TotalBytesNeutered() != 3600 {
		t.Fatal("late ACK double credited retired send")
	}
}
