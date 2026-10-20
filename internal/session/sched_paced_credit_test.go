package session

import (
	"errors"
	"testing"
	"time"
)

func TestPacedStreamChargesOnlyWrittenChunk(t *testing.T) {
	s := newSched(make(chan struct{}))
	s.bandwidth = fakeBandwidth(1000000)
	e := schedEntry{w: Normal.Weight()}
	other := schedEntry{w: High.Weight(), reg: true, inWrite: 1, credit: 100000, last: time.Now()}
	s.set[&other] = struct{}{}
	s.slow.Store(true)
	stop := errors.New("stop")
	var written int
	_, _ = s.write(&e, Normal, make([]byte, 65536), func(b []byte) (int, error) { written = len(b); return len(b), stop }, make(chan struct{}), func() time.Time { return time.Time{} })
	want := s.share(&e) - written
	if e.credit != want {
		t.Fatalf("credit=%d want=%d written=%d", e.credit, want, written)
	}
}
