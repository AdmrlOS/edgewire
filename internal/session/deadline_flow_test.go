package session

import (
	"testing"
	"time"
)

func TestDeadlineStreamRoundTrip(t *testing.T) {
	testDeadlineRoundTrip(t, "stream")
}
func TestDeadlineDatagramRoundTrip(t *testing.T) { testDeadlineRoundTrip(t, "datagram") }
func testDeadlineRoundTrip(t *testing.T, transport string) {
	p := mustPair(t, pairOpts{})
	ctx := ctx10(t)
	done := make(chan error, 1)
	go func() {
		r, err := p.dev.AcceptFlow(ctx)
		if err != nil {
			done <- err
			return
		}
		f, err := r.Accept()
		if err != nil {
			done <- err
			return
		}
		b, err := f.Recv(ctx)
		if err == nil {
			err = f.Send(b)
		}
		done <- err
	}()
	f, err := p.cli.OpenFlow(ctx, "udp", WithDeadline(150*time.Millisecond, transport, 4096))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Send([]byte("whole message")); err != nil {
		t.Fatal(err)
	}
	b, err := f.Recv(ctx)
	if err != nil || string(b) != "whole message" {
		t.Fatalf("%q %v", b, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
