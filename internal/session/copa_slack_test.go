package session

import (
	"testing"
	"testing/synctest"
	"time"
)

type slackCapacity struct{ measuredCapacity }

func (*slackCapacity) DelaySample() time.Duration { return 40 * time.Millisecond }
func (*slackCapacity) SetScavengerRate(int64)     {}
func TestCopaTightestDeadlineSlack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSched(make(chan struct{}))
		s.bandwidth = &slackCapacity{}
		loose, tight := &schedEntry{w: 4}, &schedEntry{w: 4}
		s.offerDeadline(loose, 336, 150*time.Millisecond)
		s.offerDeadline(tight, 336, 50*time.Millisecond)
		if got := s.queueTarget(time.Now(), 40*time.Millisecond); got != 10*time.Millisecond {
			t.Fatalf("queue target %v, want 10ms from tightest 30ms slack", got)
		}
		time.Sleep(101 * time.Millisecond)
		s.offerDeadline(loose, 336, 150*time.Millisecond)
		if got := s.queueTarget(time.Now(), 40*time.Millisecond); got != 20*time.Millisecond {
			t.Fatalf("idle tight Deadline retained: %v", got)
		}
	})
}
