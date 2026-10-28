package session

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// The accepting endpoint must protect its own outbound Lossy traffic too.
func TestAcceptedLossySendActivatesCommandsFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := mustPair(t, pairOpts{})
		accepted := make(chan Flow, 1)
		go func() {
			r, err := p.dev.AcceptFlow(context.Background())
			if err != nil {
				return
			}
			f, err := r.Accept()
			if err == nil {
				accepted <- f
			}
		}()
		client, err := p.cli.OpenFlow(context.Background(), "udp", WithLossy(10000, 150*time.Millisecond, 0))
		if err != nil {
			t.Fatal(err)
		}
		server := <-accepted
		defer client.Close()
		defer server.Close()
		if p.dev.sched.deadlineActive() {
			t.Fatal("idle flow unexpectedly activates bulk pacing")
		}
		if err := server.Send(make([]byte, 1100)); err != nil {
			t.Fatal(err)
		}
		if !p.dev.sched.deadlineActive() {
			t.Fatal("accepted Lossy send failed to activate device commands-first")
		}
		if p.cli.sched.deadlineActive() {
			t.Fatal("receive-only client unexpectedly activates bulk pacing")
		}
		client.Close()
		server.Close()
		p.cli.Close(OK, "")
		p.dev.Close(OK, "")
	})
}
