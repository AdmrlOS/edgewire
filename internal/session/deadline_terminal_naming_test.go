package session

import "testing"

func TestDeadlineTerminalSeparatesUnsentAndUnconfirmed(t *testing.T) {
	c := &Conn{}
	d := &deadlineFlow{f: &flow{c: c}}
	unsent := d.submitted()
	sent := d.submitted()
	d.markTransmitted(sent)
	d.terminal(unsent, deadlineExpired)
	d.terminal(sent, deadlineExpired)
	d.terminal(sent, deadlineAcknowledged)
	if c.dlExpiredUnsent.Load() != 1 || c.dlUnconfirmed.Load() != 1 {
		t.Fatalf("unsent=%d unconfirmed=%d", c.dlExpiredUnsent.Load(), c.dlUnconfirmed.Load())
	}
	if c.dlExpired.Load() != 2 || c.dlAcknowledged.Load() != 0 {
		t.Fatal("aggregate or exactly-once accounting changed")
	}
}
