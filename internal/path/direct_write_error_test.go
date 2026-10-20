package path

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"

	quic "github.com/AdmrlOS/quic-go"
	"golang.org/x/net/ipv4"
)

// When the ICE agent is closed from outside, pion calls SetDeadline(now) on
// every candidate conn before the kernel socket is closed. The direct send
// path must drop in that window like a lossy link until the owner swaps or
// closes the path: quic-go treats any send error as fatal to the connection.
// A natural client-killed rescue fallback died with "write udp ... i/o timeout"
// instead of handing over to the packet relay.
func TestDirectWriteDropsWhileAgentIsRetiring(t *testing.T) {
	c, _ := icePair(t)
	pc := QUICPacketConn(NewMeter(c))
	oob, ok := pc.(quic.OOBCapablePacketConn)
	if !ok {
		t.Fatal("direct ICE socket lost UDP capabilities")
	}
	s, _ := c.selectedSocket()
	if s == nil {
		t.Fatal("no selected direct socket")
	}
	if err := s.SetDeadline(time.Now()); err != nil { // exactly what pion does when closing a candidate
		t.Fatal(err)
	}
	payload := make([]byte, 1200)
	if _, _, err := oob.WriteMsgUDP(payload, nil, &net.UDPAddr{}); err != nil {
		t.Fatalf("WriteMsgUDP surfaced %v while the agent is retiring", err)
	}
	batch, ok := pc.(interface {
		WriteBatch([]ipv4.Message, int) (int, error)
	})
	if !ok {
		t.Fatal("direct conn lost WriteBatch")
	}
	ms := []ipv4.Message{{Buffers: [][]byte{payload}}, {Buffers: [][]byte{payload}}}
	if n, err := batch.WriteBatch(ms, 0); err != nil || n != len(ms) {
		t.Fatalf("WriteBatch n=%d err=%v while the agent is retiring", n, err)
	}
}

// The drop applies only while the path is still owned; after Close a write
// must fail so a finished session cannot spin on a dead socket.
func TestDirectWriteFailsAfterPathClose(t *testing.T) {
	c, _ := icePair(t)
	pc := QUICPacketConn(NewMeter(c))
	oob := pc.(quic.OOBCapablePacketConn)
	s, _ := c.selectedSocket()
	if s == nil {
		t.Fatal("no selected direct socket")
	}
	_ = s.SetDeadline(time.Now())
	_ = c.Close()
	_, _, err := oob.WriteMsgUDP(make([]byte, 1200), nil, &net.UDPAddr{})
	if err == nil || !(errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, net.ErrClosed)) {
		t.Fatalf("write after Close err=%v, want a timeout or closed error", err)
	}
}
