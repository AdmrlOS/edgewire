package session

import (
	"context"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"io"
	"testing"
	"time"
)

// vnet sockets have no DF capability; real OOB discovery / silent reduction is
// separately gated in the fork's TestRevalidatePathMTURealQUIC.
func TestVirtualMTU1280PathEvents(t *testing.T) {
	e := testkit.NewNetChange(t)
	e.SetMTU(1280)
	var a, b *measurePath
	p := mustPair(t, pairOpts{paths: func(tb testing.TB) (path.PathConn, path.PathConn) {
		x, err := e.Cli.ListenPacket("udp4", "10.0.0.2:30000")
		if err != nil {
			t.Fatal(err)
		}
		y, err := e.Dev.ListenPacket("udp4", "10.0.0.9:30000")
		if err != nil {
			t.Fatal(err)
		}
		a = &measurePath{PacketConn: x, remote: y.LocalAddr(), events: make(chan path.Event, 8)}
		b = &measurePath{PacketConn: y, remote: x.LocalAddr(), events: make(chan path.Event, 8)}
		return a, b
	}})
	go echoServer(p.dev)
	s, err := p.cli.OpenStream(context.Background(), "echo")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i, k := range []path.Kind{path.Direct, path.RelayUDP, path.Direct, path.Direct} {
		if i == 3 {
			e.SetMTU(1280)
		} else if i == 1 {
			e.SetMTU(1400)
		}
		a.events <- path.Event{Type: path.EventPathChanged, Info: path.Info{Kind: k}, Generation: uint32(i)}
		b.events <- path.Event{Type: path.EventPathChanged, Info: path.Info{Kind: k}, Generation: uint32(i)}
		s.SetDeadline(time.Now().Add(2 * time.Second))
		payload := make([]byte, 32768)
		payload[0] = byte(i)
		if _, err = s.Write(payload); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(payload))
		if _, err = io.ReadFull(s, got); err != nil {
			t.Fatalf("phase%d: %v", i, err)
		}
		if got[0] != byte(i) {
			t.Fatal("corrupt payload")
		}
	}
}
