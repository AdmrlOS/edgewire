package path

import (
	"bytes"
	"golang.org/x/net/ipv4"
	"testing"
	"time"
)

func TestDirectReadDeadlineChange(t *testing.T) {
	c, _ := icePair(t)
	pc := QUICPacketConn(NewMeter(c))
	done := make(chan error, 1)
	go func() { _, _, err := pc.ReadFrom(make([]byte, 128)); done <- err }()
	_ = pc.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("deadline ignored")
		}
	case <-time.After(time.Second):
		t.Fatal("deadline did not wake read")
	}
}

func TestDirectReadBatchPreservesOOB(t *testing.T) {
	p := &ICEPath{packets: make(chan directPacket, 4), closed: make(chan struct{}), readChanged: make(chan struct{}), now: time.Now}
	p.info.Store(Info{Kind: Direct})
	d := &directConn{MeterConn: NewMeter(p), p: p}
	original := []byte{1, 2, 3, 4}
	p.packets <- directPacket{data: []byte{0x40}, oob: original, flags: 8}
	ms := []ipv4.Message{{Buffers: [][]byte{make([]byte, 128)}, OOB: make([]byte, 128)}}
	n, err := d.ReadBatch(ms, 0)
	if err != nil || n != 1 || ms[0].Flags != 8 || !bytes.Equal(ms[0].OOB[:ms[0].NN], original) {
		t.Fatalf("OOB lost: %+v %v", ms, err)
	}
}
