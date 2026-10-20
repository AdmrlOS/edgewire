package session

import "testing"

func TestTerminalErrorRetainsClose(t *testing.T) {
	p := mustPair(t, pairOpts{})
	if err := p.dev.Close(Revoked, "policy changed"); err != nil {
		t.Fatal(err)
	}
	<-p.cli.Done()
	e := p.cli.TerminalError()
	if e == nil || e.Code != Revoked || e.Reason != "policy changed" {
		t.Fatalf("terminal: %+v", e)
	}
}
