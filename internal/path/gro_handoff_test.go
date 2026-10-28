package path

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5/packetio"
	"golang.org/x/net/ipv4"
)

func groFixture() (*ICEPath, *iceSocket, *directConn, *net.UDPAddr) {
	p := &ICEPath{packets: make(chan directPacket, 1), closed: make(chan struct{}), readChanged: make(chan struct{}), now: time.Now}
	p.info.Store(Info{Kind: Direct})
	s := &iceSocket{owner: &socketNet{p: p}}
	a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9000}
	p.directTarget.Store(&socketTarget{socket: s, remote: a})
	p.directActive.Store(true)
	return p, s, &directConn{MeterConn: NewMeter(p), p: p}, a
}

func TestGROHandoffOwnsWholeSuperPacket(t *testing.T) {
	p, s, d, a := groFixture()
	data := append(bytes.Repeat([]byte{0x40}, 4800), 0x41, 0x42)
	m := ipv4.Message{Buffers: [][]byte{data}, N: len(data), OOB: []byte{8, 9}, NN: 2, Addr: a}
	s.deliverBatchMessage(&m, 1200)
	if len(p.packets) != 1 || s.queueDrops.Load() != 0 {
		t.Fatalf("handoff queues=%d drops=%d; want one owned super-packet, zero drops", len(p.packets), s.queueDrops.Load())
	}
	clear(data)
	clear(m.OOB)
	for i := 0; i < 5; i++ {
		b, o := make([]byte, 2048), make([]byte, 256)
		n, nn, _, _, err := d.ReadMsgUDP(b, o)
		want := 1200
		if i == 4 {
			want = 2
		}
		if err != nil || n != want || nn != 2 || o[0] != 8 || b[0] != byte(0x40+i/4) {
			t.Fatalf("segment %d n=%d nn=%d err=%v first=%x", i, n, nn, err, b[0])
		}
	}
}

func TestDirectHandoffBackpressure(t *testing.T) {
	p, s, d, a := groFixture()
	m := ipv4.Message{Buffers: [][]byte{{0x40}}, N: 1, Addr: a}
	s.deliver(&m)
	done := make(chan struct{})
	go func() { s.deliver(&m); close(done) }()
	select {
	case <-done:
		t.Fatal("full handoff silently dropped packet instead of applying backpressure")
	case <-time.After(20 * time.Millisecond):
	}
	_, _, _, _, _ = d.ReadMsgUDP(make([]byte, 10), nil)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("consumer did not unblock dispatcher")
	}
	close(p.closed)
}

func TestGROHandoffHonorsExpiredDeadline(t *testing.T) {
	_, s, d, a := groFixture()
	m := ipv4.Message{Buffers: [][]byte{bytes.Repeat([]byte{0x40}, 2400)}, N: 2400, Addr: a}
	s.deliverBatchMessage(&m, 1200)
	_, _, _, _, err := d.ReadMsgUDP(make([]byte, 2048), nil)
	if err != nil {
		t.Fatal(err)
	}
	d.p.mu.Lock()
	d.p.rd = time.Now().Add(-time.Second)
	d.p.mu.Unlock()
	_, _, _, _, err = d.ReadMsgUDP(make([]byte, 2048), nil)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("pending GRO segment ignored deadline: %v", err)
	}
}

func TestDirectHandoffRetirementUnblocks(t *testing.T) {
	_, s, _, a := groFixture()
	s.done = make(chan struct{})
	m := ipv4.Message{Buffers: [][]byte{{0x40}}, N: 1, Addr: a}
	s.deliver(&m)
	done := make(chan struct{})
	go func() { s.deliver(&m); close(done) }()
	close(s.done)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("socket retirement left dispatcher blocked")
	}
}

func TestGROMixedConsentStaysWithICE(t *testing.T) {
	p, s, d, a := groFixture()
	p.packets = make(chan directPacket, 4)
	s.ice = packetio.NewBuffer()
	defer s.ice.Close()
	consent := stun.MustBuild(stun.TransactionID, stun.BindingRequest).Raw
	data := append(append(append([]byte{}, bytes.Repeat([]byte{0x40}, len(consent))...), consent...), bytes.Repeat([]byte{0x41}, len(consent))...)
	m := ipv4.Message{Buffers: [][]byte{data}, N: len(data), Addr: a}
	s.deliverBatchMessage(&m, len(consent))
	out := make([]byte, 256)
	n, _, err := s.ice.Read(out, nil)
	if err != nil || !bytes.Equal(out[18:n], consent) {
		t.Fatalf("consent demux: n=%d err=%v", n, err)
	}
	for _, want := range []byte{0x40, 0x41} {
		n, _, _, _, err := d.ReadMsgUDP(out, nil)
		if err != nil || n != len(consent) || out[0] != want {
			t.Fatalf("payload demux n=%d err=%v", n, err)
		}
	}
}

func BenchmarkGROHandoff(b *testing.B) {
	_, s, d, a := groFixture()
	m := ipv4.Message{Buffers: [][]byte{bytes.Repeat([]byte{0x40}, 1200*32)}, N: 1200 * 32, Addr: a}
	out := make([]ipv4.Message, 32)
	for i := range out {
		out[i].Buffers = [][]byte{make([]byte, 2048)}
	}
	// A larger queue permits the pre-batching implementation as a baseline.
	d.p.packets = make(chan directPacket, 64)
	b.ReportAllocs()
	b.SetBytes(int64(m.N))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.deliverBatchMessage(&m, 1200)
		_, _ = d.ReadBatch(out, 0)
	}
}
