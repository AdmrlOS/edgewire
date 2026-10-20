package session

import (
	"testing"
	"time"
)

func TestDeadlineDatagramLimitShrinks(t *testing.T) {
	p := mustPair(t, pairOpts{})
	f := p.cli.newFlow(1, "udp", Normal)
	f.enableDeadline(FlowOpen{DlMs: 500, DlTr: "datagram", DlWin: 256})
	defer f.shut()
	f.dl.datagram(deadlineMessage{body: make([]byte, 900), until: time.Now().Add(time.Second)})
	d := f.dl
	d.dgLimit.Store(800)
	d.tick(time.Now())
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.pending) != 0 || p.cli.dlExpired.Load() != 1 {
		t.Fatalf("pending=%d expired=%d", len(d.pending), p.cli.dlExpired.Load())
	}
}
