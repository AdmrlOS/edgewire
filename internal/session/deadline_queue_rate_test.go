package session

import (
	"testing"
	"time"
)

func TestDeadlineQueueRateCapacity(t *testing.T) {
	var q deadlineSendQueue
	now := time.Now()
	q.recordSent(now, 1000)
	q.recordSent(now.Add(500*time.Millisecond), 1000)
	if got := q.capacity(now.Add(500 * time.Millisecond)); got != 2000 {
		t.Fatalf("capacity=%d want 2000 bytes/s", got)
	}
	if got := q.capacity(now.Add(3 * time.Second)); got != 1200 {
		t.Fatalf("idle capacity=%d", got)
	}
}
