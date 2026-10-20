package path

import (
	"bytes"
	"golang.org/x/net/ipv4"
	"testing"
	"time"
)

func TestDirectReadBatchDrainsQueuedPackets(t *testing.T) {
	p := &ICEPath{packets: make(chan directPacket, 4), closed: make(chan struct{}), readChanged: make(chan struct{}), now: time.Now}
	p.info.Store(Info{Kind: Direct})
	m := NewMeter(p)
	d := &directConn{MeterConn: m, p: p}
	for i := 0; i < 3; i++ {
		p.packets <- directPacket{data: []byte{byte(i)}, oob: []byte{9}}
	}
	ms := make([]ipv4.Message, 4)
	for i := range ms {
		ms[i].Buffers = [][]byte{make([]byte, 10)}
		ms[i].OOB = make([]byte, 10)
	}
	n, err := d.ReadBatch(ms, 0)
	if err != nil || n != 3 {
		t.Fatalf("batch n=%d err=%v", n, err)
	}
	for i := 0; i < n; i++ {
		if !bytes.Equal(ms[i].Buffers[0][:ms[i].N], []byte{byte(i)}) || ms[i].NN != 1 {
			t.Fatalf("packet %d corrupt", i)
		}
	}
	if m.Bytes(Direct, false) != 3 {
		t.Fatal("batch accounting lost")
	}
}
