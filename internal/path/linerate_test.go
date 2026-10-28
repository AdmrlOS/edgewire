package path

import (
	"golang.org/x/net/ipv4"
	"net"
	"testing"
	"time"
)

func BenchmarkDirectDispatch(b *testing.B) {
	p := &ICEPath{packets: make(chan directPacket, 256), closed: make(chan struct{}), readChanged: make(chan struct{}), now: time.Now}
	p.info.Store(Info{Kind: Direct})
	s := &iceSocket{owner: &socketNet{p: p}}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9000}
	p.directTarget.Store(&socketTarget{socket: s, remote: addr})
	p.directActive.Store(true)
	d := &directConn{MeterConn: NewMeter(p), p: p}
	m := ipv4.Message{Buffers: [][]byte{make([]byte, 1452)}, N: 1452, OOB: make([]byte, 32), NN: 32, Addr: addr}
	out := make([]byte, 2000)
	oob := make([]byte, 256)
	b.ReportAllocs()
	b.SetBytes(1452)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.deliver(&m)
		_, _, _, _, _ = d.ReadMsgUDP(out, oob)
	}
}
