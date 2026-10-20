package cc

import (
	"testing"
	"time"
)

func TestAdmissionPacingBacksOffQueueDelay(t *testing.T) {
	var e Estimate
	e.sampled.Store(true)
	e.bandwidth.Store(1000000)
	e.pacing.Store(3000000)
	e.queueDelay.Store(int64(5 * time.Millisecond))
	if got := e.AdmissionRate(); got != 1100000 {
		t.Fatalf("probe=%d", got)
	}
	e.queueDelay.Store(int64(20 * time.Millisecond))
	if got := e.AdmissionRate(); got != 800000 {
		t.Fatalf("drain=%d", got)
	}
}
