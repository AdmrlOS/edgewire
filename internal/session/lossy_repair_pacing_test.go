package session

import "testing"

func TestLossyRepairUsesConnectionPacing(t *testing.T) {
	p := mustPair(t, pairOpts{})
	f := p.cli.newFlow(123, "udp", Normal)
	defer f.shut()
	f.enableLossy(FlowOpen{LossPPM: 1000, LatMs: 300, OvhPPM: 1000000})
	if f.tx.control.bandwidth != nil {
		t.Fatal("repair duplicates connection pacing with an application-limited delivery-rate veto")
	}
}
