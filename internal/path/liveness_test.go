package path

import (
	grant "github.com/AdmrlOS/edgewire/internal/transportcfg"
	"testing"
	"time"
)

func TestSilenceEstimatorFreezesDuringOutage(t *testing.T) {
	var e silenceEstimator
	now := time.Now()
	live := grant.LivenessFast
	e.observe(now, live.Keepalive())
	for i := 0; i < 30; i++ {
		now = now.Add(live.Keepalive())
		e.observe(now, live.Keepalive())
	}
	if e.loss() != 0 {
		t.Fatal("clean link not clean")
	}
	now = now.Add(3 * live.Keepalive())
	e.observe(now, live.Keepalive())
	if e.loss() == 0 {
		t.Fatal("missed inbound probes ignored")
	}
	if e.loss() < .18 {
		t.Fatal("sparse inbound evidence must retain conservative loss prior")
	}
	before := e.loss()
	e.observe(now, live.Keepalive())
	if e.loss() != before {
		t.Fatal("silence must not inflate loss")
	}
}
