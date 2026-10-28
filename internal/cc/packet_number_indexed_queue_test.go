package cc

import (
	"math"
	"runtime"
	"testing"
	"time"
)

func TestPacketQueueRemovalAndReuse(t *testing.T) {
	q := newPacketNumberIndexedQueue[int](8)
	v := 42
	for _, pn := range []int64{1, 100, math.MaxInt64} {
		if !q.Emplace(pn, &v) {
			t.Fatal("insertion rejected", pn)
		}
	}
	if q.Emplace(100, &v) || q.Emplace(2, &v) || q.Emplace(invalidPacketNumber, &v) || q.Emplace(5, nil) {
		t.Fatal("invalid insertion accepted")
	}
	calls := 0
	if !q.Remove(math.MaxInt64, func(got int) {
		calls++
		if got != v {
			t.Fatal(got)
		}
	}) || q.Remove(math.MaxInt64, nil) || calls != 1 {
		t.Fatal("duplicate removal")
	}
	if q.LastPacket() != math.MaxInt64 || q.GetEntry(1) == nil {
		t.Fatal("tail or low sample lost")
	}
	q.RemoveUpTo(100)
	if q.FirstPacket() != 100 || q.GetEntry(100) == nil {
		t.Fatal("exclusive boundary")
	}
	q.Remove(100, nil)
	if !q.IsEmpty() || q.FirstPacket() != invalidPacketNumber || q.LastPacket() != invalidPacketNumber || q.EntrySlotsUsed() != 0 {
		t.Fatal("empty state")
	}
	if !q.Emplace(0, &v) {
		t.Fatal("reuse after empty")
	}
	*q.GetEntry(0) = 99
	if *q.GetEntry(0) != 99 {
		t.Fatal("entry pointer is not mutable")
	}
}

func TestPacketQueueReorderedRetention(t *testing.T) {
	q := newPacketNumberIndexedQueue[int](8)
	for pn := int64(1); pn <= 10000; pn++ {
		v := int(pn)
		q.Emplace(pn*1000, &v)
	}
	for pn := int64(10000); pn >= 2; pn-- {
		q.Remove(pn*1000, nil)
	}
	if q.NumberOfPresentEntries() != 1 || *q.GetEntry(1000) != 1 || q.highWater > 4 {
		t.Fatal("retained history not compacted", q.highWater)
	}
}

// This diagnostic records real heap changes without noisy timing/GC assertions.
func TestPacketQueueMemoryScaling(t *testing.T) {
	for _, span := range []int64{32768, 1000000} {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		q := newPacketNumberIndexedQueue[connectionStateOnSentPacket](8)
		v := connectionStateOnSentPacket{}
		q.Emplace(1, &v)
		for pn := int64(2); pn <= span; pn++ {
			q.Emplace(pn, &v)
			q.Remove(pn, nil)
		}
		runtime.GC()
		runtime.ReadMemStats(&after)
		t.Logf("PN span=%d retained=%d slots=%d heap_delta=%d cumulative_alloc=%d", span, q.NumberOfPresentEntries(), q.EntrySlotsUsed(), int64(after.HeapAlloc)-int64(before.HeapAlloc), after.TotalAlloc-before.TotalAlloc)
		runtime.KeepAlive(q)
	}
}

func BenchmarkPacketQueueSendAck(b *testing.B) {
	for _, reordered := range []bool{false, true} {
		name := "ordered"
		if reordered {
			name = "reordered"
		}
		b.Run(name, func(b *testing.B) {
			q := newPacketNumberIndexedQueue[connectionStateOnSentPacket](8)
			v := connectionStateOnSentPacket{}
			// Keep one old sample to exercise the historical amplification path.
			q.Emplace(0, &v)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				start := int64(i)*64 + 1
				for pn := start; pn < start+64; pn++ {
					q.Emplace(pn, &v)
				}
				for j := int64(0); j < 64; j++ {
					pn := start + j
					if reordered {
						pn = start + 63 - j
					}
					if q.GetEntry(pn) == nil {
						b.Fatal(pn)
					}
					q.Remove(pn, nil)
				}
			}
		})
	}
}

func BenchmarkPacketQueueWindowSendAck(b *testing.B) {
	for _, reverse := range []bool{false, true} {
		name := "ordered"
		if reverse {
			name = "reordered"
		}
		b.Run(name, func(b *testing.B) {
			q := newPacketNumberIndexedQueue[connectionStateOnSentPacket](8)
			v := connectionStateOnSentPacket{}
			for pn := int64(0); pn < 256; pn++ {
				q.Emplace(pn, &v)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				base := int64(i) * 64
				for j := int64(0); j < 64; j++ {
					q.Emplace(base+256+j, &v)
				}
				for j := int64(0); j < 64; j++ {
					pn := base + j
					if reverse {
						pn = base + 63 - j
					}
					if q.GetEntry(pn) == nil {
						b.Fatal(pn)
					}
					q.Remove(pn, nil)
				}
			}
		})
	}
}

func TestPacketQueueControllerReorderedAndDuplicateTerminals(t *testing.T) {
	var estimate Estimate
	c := estimate.Factory(testRTT{}, 1200).(*controller)
	now := time.Now()
	for _, pn := range []int64{1, 100, 10000} {
		c.OnPacketSent(now.Add(time.Duration(pn)*time.Microsecond), 1200, pn, 1200, true)
	}
	c.OnCongestionEvent(10000, 1200, 3600)
	c.OnCongestionEvent(10000, 1200, 2400)
	if c.sampler.connectionStateMap.GetEntry(1) == nil || c.sampler.connectionStateMap.GetEntry(100) == nil {
		t.Fatal("high loss pruned low outstanding sample")
	}
	c.OnPacketAcked(1, 1200, 2400, now.Add(time.Second))
	acked := c.sampler.TotalBytesAcked()
	c.OnPacketAcked(1, 1200, 1200, now.Add(2*time.Second))
	if c.sampler.TotalBytesAcked() != acked {
		t.Fatal("duplicate ACK credited twice")
	}
	if c.sampler.connectionStateMap.NumberOfPresentEntries() != 1 || c.sampler.connectionStateMap.GetEntry(100) == nil {
		t.Fatal("wrong sample retained")
	}
	c.OnPacketAcked(100, 1200, 1200, now.Add(3*time.Second))
	if !c.sampler.connectionStateMap.IsEmpty() {
		t.Fatal("terminal samples retained")
	}
}

func TestPacketQueuePinnedSampleSparseProgression(t *testing.T) {
	b := newBandwidthSampler(10)
	now := time.Unix(1, 0)
	b.OnPacketSent(now, 1, 1200, 0, true)
	for pn := int64(2); pn <= 1_000_001; pn++ {
		b.OnPacketSent(now.Add(time.Duration(pn)*time.Microsecond), pn, 1200, 1200, true)
		b.onPacketAcknowledged(now.Add(time.Duration(pn)*time.Microsecond+time.Millisecond), pn)
		b.connectionStateMap.Remove(pn, nil)
		if pn%4096 == 0 && b.connectionStateMap.EntrySlotsUsed() > 2 {
			t.Fatalf("one retained sample after PN %d occupies %d slots", pn, b.connectionStateMap.EntrySlotsUsed())
		}
	}
	if b.connectionStateMap.NumberOfPresentEntries() != 1 || b.connectionStateMap.GetEntry(1) == nil {
		t.Fatal("dropped low outstanding sample")
	}
	s := b.onPacketAcknowledged(now.Add(2*time.Second), 1)
	if !s.stateAtSend.isValid || s.bandwidth == 0 {
		t.Fatal("late low ACK lost its sample")
	}
	b.OnPacketNeutered(1)
	if !b.connectionStateMap.IsEmpty() {
		t.Fatal("not empty after exact retirement")
	}
}
