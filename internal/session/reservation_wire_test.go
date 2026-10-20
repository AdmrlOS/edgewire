package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestHighDeadlineAdmissionIncludesPacketOverhead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		s.bandwidth = fakeBandwidth(562500)
		bulk, dg := &schedEntry{w: 4}, &schedEntry{w: 16}
		bulk.active.Store(1)
		if err := s.reserve(bulk, 1200, nil, time.Time{}); err != nil {
			t.Fatal(err)
		}
		admitted := 0
		start := time.Now()
		for i := 0; i < 2000; i++ {
			s.paceMu.Lock()
			s.reservations[bulk].last = time.Now()
			s.paceMu.Unlock()
			time.Sleep(time.Until(start.Add(time.Duration(i) * time.Second / 2000)))
			if s.offer(dg, deadlineWireBytes(256)) {
				admitted++
			}
		}
		// 80% share of 562500 B/s, including each packet's QUIC/UDP/IP overhead.
		if admitted*336 > 452000 {
			t.Fatalf("wire overcommit: %d admitted, %d wire bytes", admitted, admitted*336)
		}
	})
}
