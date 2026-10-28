package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestBulkPolicyOverride(t *testing.T) {
	for _, tc := range []struct {
		policy BulkPolicy
		share  float64
		paced  bool
	}{{CommandsFirst, 0, false}, {BulkFirst, 0, false}, {CommandsFirst, .5, false}} {
		synctest.Test(t, func(t *testing.T) {
			s := newSched(make(chan struct{}))
			s.bandwidth = fakeBandwidth(2_500_000)
			s.bulkPolicy = tc.policy
			s.bulkShare = tc.share
			dg, bulk := &schedEntry{w: 4}, &schedEntry{w: 4}
			start := time.Now()
			for i := 0; i < 30; i++ {
				s.offer(dg, 3)
				if err := s.reserve(bulk, 1200, nil, time.Time{}); err != nil {
					t.Fatal(err)
				}
			}
			if (time.Since(start) > 0) != tc.paced {
				t.Fatalf("policy %v elapsed %v", tc.policy, time.Since(start))
			}
		})
	}
}
