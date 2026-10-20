package session

import (
	"testing"
	"time"
)

func TestDeadlineDatagramExpiryCounter(t *testing.T) {
	p := mustPair(t, pairOpts{})
	f := p.cli.newFlow(1, "udp", Normal)
	f.enableDeadline(FlowOpen{DlMs: 10, DlTr: "datagram", DlWin: 256})
	defer f.shut()
	f.dl.datagram(deadlineMessage{body: []byte("late"), until: time.Now().Add(-time.Second)})
	if p.cli.Stats().DeadlineExpired != 1 {
		t.Fatalf("expired %d", p.cli.Stats().DeadlineExpired)
	}
}
