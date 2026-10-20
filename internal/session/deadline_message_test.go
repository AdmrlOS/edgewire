package session

import (
	"io"
	"testing"
	"time"
)

func TestDeadlineMessageReadWrite(t *testing.T) {
	p := mustPair(t, pairOpts{})
	ctx := ctx10(t)
	go func() {
		r, err := p.dev.AcceptFlow(ctx)
		if err != nil {
			return
		}
		f, err := r.Accept()
		if err != nil {
			return
		}
		b, err := f.Recv(ctx)
		if err == nil {
			_ = f.Send(b)
		}
	}()
	f, err := p.cli.OpenFlow(ctx, "udp", WithDeadline(150*time.Millisecond, "stream", 4096))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, ok := f.(MessageFlow)
	if !ok {
		t.Fatal("no message Read/Write API")
	}
	if n, err := m.Write([]byte("atomic")); n != 6 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	if _, err := m.Read(make([]byte, 2)); err != io.ErrShortBuffer {
		t.Fatalf("short read: %v", err)
	}
	b := make([]byte, 6)
	if n, err := m.Read(b); n != 6 || err != nil || string(b) != "atomic" {
		t.Fatalf("%d %q %v", n, b, err)
	}
}
