package session

import (
	"testing"
	"testing/synctest"
	"time"
)

// A new protected flow must not assume a clean path before its first report.
func TestFECStartupProtection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 300, OvhPPM: 1000000})
		c.recordData(256)
		time.Sleep(10 * time.Millisecond)
		c.recordData(256)
		k, m, _ := c.chooseMDS(256)
		if k == 0 || mdsResidual(.18, k, m) > .001 {
			t.Fatalf("startup k=%d m=%d residual=%g", k, m, mdsResidual(.18, k, m))
		}
	})
}
