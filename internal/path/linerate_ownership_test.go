package path

import (
	"bytes"
	"golang.org/x/net/ipv4"
	"net"
	"testing"
	"time"
)

func TestDirectDispatchOwnsQueuedData(t *testing.T) {
	p := &ICEPath{packets: make(chan directPacket, 4), closed: make(chan struct{}), readChanged: make(chan struct{}), now: time.Now}
	p.info.Store(Info{Kind: Direct})
	s := &iceSocket{owner: &socketNet{p: p}}
	a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9000}
	p.directTarget.Store(&socketTarget{socket: s, remote: a})
	p.directActive.Store(true)
	d := &directConn{MeterConn: NewMeter(p), p: p}
	for round := 0; round < 100; round++ {
		data := bytes.Repeat([]byte{byte(round)}, 1452)
		oob := []byte{byte(round), 9}
		m := ipv4.Message{Buffers: [][]byte{data}, N: len(data), OOB: oob, NN: len(oob), Addr: a}
		for i := 0; i < 4; i++ {
			s.deliver(&m)
		}
		clear(data)
		clear(oob)
		ms := make([]ipv4.Message, 4)
		for i := range ms {
			ms[i].Buffers = [][]byte{make([]byte, 2048)}
			ms[i].OOB = make([]byte, 256)
		}
		n, err := d.ReadBatch(ms, 0)
		if err != nil || n != 4 {
			t.Fatalf("batch %d %v", n, err)
		}
		for _, m := range ms {
			if m.N != 1452 || !bytes.Equal(m.Buffers[0][:m.N], bytes.Repeat([]byte{byte(round)}, 1452)) || !bytes.Equal(m.OOB[:m.NN], []byte{byte(round), 9}) {
				t.Fatalf("round %d: queued memory was reused before consumption", round)
			}
		}
	}
	if s.queueDrops.Load() != 0 {
		t.Fatal("queue drops", s.queueDrops.Load())
	}
}
