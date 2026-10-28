package session

import (
	"testing"
	"time"
)

func TestHomogeneousBulkRechecksContenders(t *testing.T) {
	s := newSched(make(chan struct{}))
	entries := make([]*schedEntry, 4)
	for i := range entries {
		entries[i] = &schedEntry{w: Normal.Weight(), bulk: true, reg: true, inWrite: 1, last: time.Now()}
		s.set[entries[i]] = struct{}{}
	}
	s.slow.Store(true)
	entries[0].credit = schedRound
	s.writers.Store(3) // write adds the fourth ticket
	calls := 0
	_, err := s.write(entries[0], Normal, make([]byte, 2*schedFreeChunk), func(b []byte) (int, error) {
		calls++
		if calls == 1 {
			// A datagram becomes active between bounded stream quanta.
			s.mu.Lock()
			x := &schedEntry{w: High.Weight(), reg: true, inWrite: 1, credit: schedRound}
			s.set[x] = struct{}{}
			s.mu.Unlock()
		}
		return len(b), nil
	}, nil, func() time.Time { return time.Now().Add(time.Millisecond) })
	if err == nil || calls != 2 {
		t.Fatalf("new latency contender ignored: calls=%d err=%v", calls, err)
	}
}

func TestHomogeneousBulkUsesBoundedQuantum(t *testing.T) {
	s := newSched(make(chan struct{}))
	// Four registered ordinary reliable writers, no latency traffic.
	entries := make([]*schedEntry, 4)
	for i := range entries {
		entries[i] = &schedEntry{w: Normal.Weight(), bulk: true, reg: true, inWrite: 1, last: time.Now()}
		s.set[entries[i]] = struct{}{}
	}
	s.slow.Store(true)
	s.writers.Store(3) // write adds the fourth ticket
	calls := 0
	_, err := s.write(entries[0], Normal, make([]byte, schedFreeChunk), func(b []byte) (int, error) { calls++; return len(b), nil }, nil, func() time.Time { return time.Now().Add(time.Millisecond) })
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("homogeneous bulk required %d grants for one bounded quantum, want 1", calls)
	}
}
