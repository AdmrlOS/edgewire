package path

import (
	"bytes"
	"net"
	"testing"
	"time"

	quic "github.com/AdmrlOS/quic-go"
	"golang.org/x/net/ipv4"
)

func TestDirectSocketCapabilities(t *testing.T) {
	c, d := icePair(t)
	pc := QUICPacketConn(NewMeter(c))
	oob, ok := pc.(quic.OOBCapablePacketConn)
	if !ok {
		t.Fatal("direct ICE socket lost UDP capabilities")
	}
	if _, err := oob.SyscallConn(); err != nil {
		t.Fatal(err)
	}
	batch, ok := pc.(interface {
		ReadBatch([]ipv4.Message, int) (int, error)
	})
	if !ok {
		t.Fatal("OOB adapter must own ReadBatch, never unwrap a second kernel reader")
	}
	payload := bytes.Repeat([]byte{0x40}, 1200)
	if _, err := d.WriteTo(payload, VirtualRemote()); err != nil {
		t.Fatal(err)
	}
	if err := pc.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	ms := []ipv4.Message{{Buffers: [][]byte{make([]byte, 2048)}, OOB: make([]byte, 128)}}
	n, err := batch.ReadBatch(ms, 0)
	if err != nil || n != 1 || !bytes.Equal(ms[0].Buffers[0][:ms[0].N], payload) {
		t.Fatalf("receive n=%d err=%v", n, err)
	}
	if ms[0].Addr.String() != VirtualRemote().String() {
		t.Fatal("QUIC address changed")
	}
	if _, _, err := oob.WriteMsgUDP(payload, nil, &net.UDPAddr{}); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 2048)
	_ = d.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := d.ReadFrom(b); err != nil || !bytes.Equal(b[:n], payload) {
		t.Fatalf("send n=%d err=%v", n, err)
	}
}
