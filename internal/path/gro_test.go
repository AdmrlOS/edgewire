package path

import (
	"github.com/pion/transport/v5/packetio"
	"golang.org/x/net/ipv4"
	"testing"
)

func TestGROSplitBeforeICEClassification(t *testing.T) {
	p := &ICEPath{packets: make(chan directPacket, 4)}
	s := &iceSocket{owner: &socketNet{p: p}, ice: packetio.NewBuffer()}
	// Unselected/relay data must still go through pion, one datagram at a time.
	a := virtualRemote
	m := ipv4.Message{Buffers: [][]byte{[]byte{0x40, 1, 0x40, 2}}, N: 4, Addr: a}
	s.deliverBatchMessage(&m, 2)
	b := make([]byte, 20)
	for i := 1; i <= 2; i++ {
		n, _, err := s.ice.Read(b, nil)
		if err != nil || n != 20 || b[19] != byte(i) {
			t.Fatalf("segment %d: n=%d err=%v bytes=%v", i, n, err, b)
		}
	}
}
