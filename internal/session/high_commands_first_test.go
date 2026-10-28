package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestHighStreamActivatesCommandsFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		s.bandwidth = fakeBandwidth(2_500_000)
		high := &schedEntry{w: High.Weight()}
		_, err := s.write(high, High, make([]byte, 64), func(b []byte) (int, error) { return len(b), nil }, nil, func() time.Time { return time.Time{} })
		if err != nil {
			t.Fatal(err)
		}
		if !s.deadlineActive() {
			t.Fatal("High stream did not reserve command headroom")
		}
	})
}
