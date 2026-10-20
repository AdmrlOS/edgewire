package cc

import "testing"

func TestBBRPathMTUShrink(t *testing.T) {
	var e Estimate
	c := e.Factory(testRTT{}, 1452)
	c.SetMaxDatagramSize(1200)
	if c.GetCongestionWindow() < 4*1200 || !c.CanSend(0) {
		t.Fatal("invalid window after shrink")
	}
	c.SetMaxDatagramSize(1452)
}
