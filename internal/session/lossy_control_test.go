package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestLossyControlBudgets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 40, OvhPPM: 500000})
		c.feedback(FlowStats{Rx: 100, LostRaw: 10})
		// 100 messages/s: latency permits k<=5, overhead requires k>=3 for
		// 256-byte messages (the parity shard includes a two-byte length).
		c.interval = 10 * time.Millisecond
		k, unmet := c.choose(256)
		if k != 3 || !unmet {
			t.Fatalf("k=%d unmet=%v", k, unmet)
		}
		c.interval = 100 * time.Millisecond
		if k, _ = c.choose(256); k != 0 {
			t.Fatalf("latency cannot admit protection: k=%d", k)
		}
		c.open.LossPPM = 1000000
		if k, _ = c.choose(256); k != 0 {
			t.Fatalf("L=1 adds parity: k=%d", k)
		}
	})
}

func TestLossyControlHysteresisAndNoticeRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 1000, OvhPPM: 500000})
		c.interval = time.Millisecond
		c.feedback(FlowStats{Rx: 100})
		time.Sleep(5 * time.Second)
		c.feedback(FlowStats{Rx: 100})
		if k, _ := c.choose(256); k != 0 {
			t.Fatalf("zero loss k=%d", k)
		}
		time.Sleep(2 * time.Second)
		c.feedback(FlowStats{Rx: 100, LostRaw: 10})
		if k, _ := c.choose(256); k == 0 {
			t.Fatal("loss failed to reactivate parity")
		}
		if !c.notice(true) || c.notice(true) {
			t.Fatal("notice not rate limited")
		}
		time.Sleep(10 * time.Second)
		if !c.notice(true) {
			t.Fatal("notice failed to resume")
		}
	})
}

func TestLossyParitySlidingWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 40, OvhPPM: 500000})
		c.recordData(256)
		if c.allowParity(258) {
			t.Fatal("overhead admitted too early")
		}
		c.recordData(256)
		if c.allowParity(258) {
			t.Fatal("length prefixes exceeded cap")
		}
		c.recordData(256)
		if !c.allowParity(258) {
			t.Fatal("valid parity rejected")
		}
		// Expiring data must not leave younger parity exceeding the cap.
		time.Sleep(900 * time.Millisecond)
		c.recordData(256)
		if c.allowParity(258) {
			t.Fatal("overhead exceeded")
		}
		time.Sleep(100 * time.Millisecond)
		if c.allowParity(258) {
			t.Fatal("old data credit reused")
		}
	})
}
