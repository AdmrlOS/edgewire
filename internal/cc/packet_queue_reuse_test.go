package cc

import (
	"math"
	"math/rand"
	"sort"
	"testing"
)

// The independent oracle stores values and sorts keys; no queue links/freelist.
func TestPacketQueueRandomizedDifferential(t *testing.T) {
	for seed := int64(0); seed < 20; seed++ {
		r := rand.New(rand.NewSource(seed))
		q := newPacketNumberIndexedQueue[int](8)
		live := map[int64]int{}
		last := int64(invalidPacketNumber)
		for step := 0; step < 10000; step++ {
			pn := int64(r.Intn(500))
			if step%2 == 0 && last >= 0 && last < math.MaxInt64-1000 {
				pn = last + int64(r.Intn(1000)+1)
			}
			if step%3 == 0 && len(live) > 0 {
				keys := make([]int64, 0, len(live))
				for n := range live {
					keys = append(keys, n)
				}
				sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
				pn = keys[r.Intn(len(keys))]
			}
			if step%997 == 0 {
				pn = math.MaxInt64
			}
			if step%991 == 0 {
				pn = invalidPacketNumber
			}
			switch r.Intn(5) {
			case 0, 1:
				v := step
				ptr := &v
				if step%31 == 0 {
					ptr = nil
				}
				want := ptr != nil && pn != invalidPacketNumber && (len(live) == 0 || pn > last)
				if got := q.Emplace(pn, ptr); got != want {
					t.Fatalf("seed=%d step=%d insert=%v want=%v", seed, step, got, want)
				}
				if want {
					live[pn] = v
					last = pn
				}
			case 2:
				v, want := live[pn]
				calls := 0
				got := q.Remove(pn, func(n int) {
					calls++
					if n != v {
						t.Fatal("callback value")
					}
				})
				if got != want || (want && calls != 1) || (!want && calls != 0) {
					t.Fatal("remove", seed, step)
				}
				delete(live, pn)
			case 3:
				q.RemoveUpTo(pn)
				for n := range live {
					if n < pn {
						delete(live, n)
					}
				}
			case 4:
				if v, ok := live[pn]; ok {
					ptr := q.GetEntry(pn)
					if ptr == nil || *ptr != v {
						t.Fatal("lookup")
					}
					*ptr++
					live[pn]++
				} else if q.GetEntry(pn) != nil {
					t.Fatal("missing lookup")
				}
			}
			if len(live) == 0 {
				last = invalidPacketNumber
			}
			first := int64(math.MaxInt64)
			for n, v := range live {
				if n < first {
					first = n
				}
				if ptr := q.GetEntry(n); ptr == nil || *ptr != v {
					t.Fatal("live value", seed, step, n)
				}
			}
			if len(live) == 0 {
				first = invalidPacketNumber
			}
			if q.FirstPacket() != first || q.LastPacket() != last || q.NumberOfPresentEntries() != len(live) || q.IsEmpty() != (len(live) == 0) {
				t.Fatal("metadata", seed, step)
			}
			prev := (*packetQueueEntry[int])(nil)
			count := 0
			for e := q.first; e != nil; e = e.next {
				if e.prev != prev || (prev != nil && prev.packet >= e.packet) {
					t.Fatal("links")
				}
				prev = e
				count++
				if count > len(live) {
					t.Fatal("cycle")
				}
			}
			if prev != q.last || count != len(live) {
				t.Fatal("list size")
			}
		}
	}
}

func TestPacketQueueFreeStorageBoundAndPayloadClearing(t *testing.T) {
	q := newPacketNumberIndexedQueue[*int](8)
	v := 42
	ptr := &v
	for pn := int64(0); pn < 10000; pn++ {
		q.Emplace(pn, &ptr)
	}
	borrowed := q.GetEntry(0)
	for pn := int64(9999); pn > 0; pn-- {
		q.Remove(pn, nil)
	}
	if *borrowed != ptr || q.GetEntry(0) != borrowed {
		t.Fatal("active borrowed pointer moved or recycled")
	}
	if q.freeCount > 128 || q.highWater > 4 {
		t.Fatal("peak retained", q.freeCount, q.highWater)
	}
	q.Remove(0, nil) // Borrow ends here, before a later Emplace can reuse it.
	count := 0
	for e := q.free; e != nil; e = e.next {
		count++
		if e.entry != nil || e.prev != nil {
			t.Fatal("free node retains payload or active link")
		}
		if count > 128 {
			t.Fatal("unbounded free list")
		}
	}
	if count != q.freeCount {
		t.Fatal("free count")
	}
}

func TestPacketQueueSmallBurstReuseAllocs(t *testing.T) {
	q := newPacketNumberIndexedQueue[connectionStateOnSentPacket](8)
	v := connectionStateOnSentPacket{}
	q.Emplace(0, &v)
	pn := int64(1)
	allocs := testing.AllocsPerRun(1000, func() {
		start := pn
		for ; pn < start+64; pn++ {
			q.Emplace(pn, &v)
		}
		for n := start; n < pn; n++ {
			q.Remove(n, nil)
		}
	})
	if allocs > 0.01 {
		t.Fatalf("small burst allocs=%g, want <=0.01", allocs)
	}
}

func TestPacketQueueSteadyReuseAllocs(t *testing.T) {
	for _, window := range []int{0, 256} {
		q := newPacketNumberIndexedQueue[connectionStateOnSentPacket](8)
		v := connectionStateOnSentPacket{}
		pn := int64(0)
		for ; pn < int64(window); pn++ {
			q.Emplace(pn, &v)
		}
		allocs := testing.AllocsPerRun(10000, func() {
			q.Emplace(pn, &v)
			q.Remove(pn-int64(window), nil)
			pn++
		})
		if allocs > 0.01 {
			t.Fatalf("window=%d allocs/send=%g, want <=0.01", window, allocs)
		}
	}
}
