package session

import (
	"crypto/tls"
	"testing"
	"time"
)

// L12: only hybrid post-quantum groups may be configured.
func TestCurvePreferencesMustBeHybrid(t *testing.T) {
	for _, bad := range [][]tls.CurveID{
		{tls.X25519}, {tls.CurveP256}, {tls.CurveP384}, {tls.SecP384r1MLKEM1024, tls.X25519}, {tls.CurveID(0xdead)},
	} {
		if _, _, err := newTLS(false, ALPNStandard, bad); err == nil {
			t.Errorf("client accepted %v", bad)
		}
		if _, _, err := newTLS(true, ALPNStandard, bad); err == nil {
			t.Errorf("server accepted %v", bad)
		}
	}
	for _, ok := range [][]tls.CurveID{nil, {tls.X25519MLKEM768}, {tls.SecP384r1MLKEM1024, tls.X25519MLKEM768}, {tls.SecP256r1MLKEM768}} {
		if _, _, err := newTLS(false, ALPNStandard, ok); err != nil {
			t.Errorf("%v refused: %v", ok, err)
		}
	}
	// And through the public entry points.
	p := newPair(t, pairOpts{devMod: func(c *Config) { c.Curves = []tls.CurveID{tls.X25519} }, hsTimeout: time.Second})
	if p.devErr == nil {
		t.Fatal("device with a classical-only curve list listened")
	}
}

// L13: flow ids must fit a varint and must not be reused while a request
// for the same id is still waiting for the application.
func TestFlowIDValidationAndDuplicatePending(t *testing.T) {
	p := mustPair(t, pairOpts{})
	open := func(id uint64) {
		t.Helper()
		if err := p.cli.writeCtrl(Msg{T: MsgFlowOpen, FlowOpen: &FlowOpen{FlowID: id, Target: "udp", Rel: RelLossy}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []uint64{0, 1 << 62, 1<<62 + 5, 1<<64 - 1} {
		open(id)
	}
	open(7)
	open(7) // duplicate while the first is still pending
	open(8)
	deadline := time.Now().Add(3 * time.Second)
	for len(p.dev.flowReqs) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // let any wrongly admitted request arrive
	if n := len(p.dev.flowReqs); n != 2 {
		t.Fatalf("%d requests queued, want 2 (ids 7 and 8)", n)
	}
	r1, r2 := <-p.dev.flowReqs, <-p.dev.flowReqs
	if r1.id != 7 || r2.id != 8 {
		t.Fatalf("queued ids %d,%d", r1.id, r2.id)
	}
	// Answering frees the pending slot; the id is then open, so still refused.
	if _, err := r1.Accept(); err != nil {
		t.Fatal(err)
	}
	p.dev.fmu.Lock()
	_, stillPending := p.dev.pendingFlows[7]
	_, isOpen := p.dev.flows[7]
	p.dev.fmu.Unlock()
	if stillPending || !isOpen {
		t.Fatalf("pending=%v open=%v after Accept", stillPending, isOpen)
	}
	open(7)
	time.Sleep(200 * time.Millisecond)
	if len(p.dev.flowReqs) != 0 {
		t.Fatal("open flow id re-admitted")
	}
	// Rejecting also frees the id.
	if err := r2.Reject(TargetDenied); err != nil {
		t.Fatal(err)
	}
	p.dev.fmu.Lock()
	_, stillPending = p.dev.pendingFlows[8]
	p.dev.fmu.Unlock()
	if stillPending {
		t.Fatal("pending id not released by Reject")
	}
}
