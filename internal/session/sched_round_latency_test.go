package session

import "testing"

func TestPacedRoundBoundsHeadOfLine(t *testing.T) {
	s := newSched(make(chan struct{}))
	s.bandwidth = fakeBandwidth(625000)
	a, b := &schedEntry{w: 4}, &schedEntry{w: 4}
	s.set[a] = struct{}{}
	s.set[b] = struct{}{}
	if n := s.share(a); n > 6250 {
		t.Fatalf("share %d can queue >10 ms of bulk ahead of Deadline", n)
	}
}
