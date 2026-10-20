package session

import (
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"testing"
	"time"
)

func TestFixedFECLocalSelection(t *testing.T) {
	c := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 300, OvhPPM: 1000000})
	c.fixed = FixedFEC{K: 8, M: 4}
	c.off = true // clean feedback must not turn a pinned code off
	k, m, _ := c.chooseMDS(256)
	if k != 8 || m != 4 {
		t.Fatalf("fixed selection = %d/%d", k, m)
	}
	c.interval = 100 * time.Millisecond
	if k, m, unmet := c.chooseMDS(256); k != 0 || m != 0 || !unmet {
		t.Fatalf("latency-violating fixed code = %d/%d %v", k, m, unmet)
	}
	c.interval = 0
	c.open.OvhPPM = 100000
	if k, m, unmet := c.chooseMDS(256); k != 0 || m != 0 || !unmet {
		t.Fatalf("over-budget fixed code = %d/%d %v", k, m, unmet)
	}
}

func TestLocalOverrideValidation(t *testing.T) {
	env := testkit.NewEnv([]string{"echo"}, func(g *grant.Grant) { g.Limits.Mbps = 10 })
	for _, cfg := range []Config{{LocalRateMbps: 11, Policy: grant.NewSessionPolicy(env.Trust, env.Signed, nil)}, {LocalRateMbps: -1}, {FixedFEC: FixedFEC{K: 1, M: 2}}, {FixedFEC: FixedFEC{K: 8}}, {FixedFEC: FixedFEC{K: 65, M: 1}}} {
		if cfg.validateCongestionControl() == nil {
			t.Fatalf("accepted invalid override %+v", cfg)
		}
	}
}
