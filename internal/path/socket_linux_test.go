//go:build linux

package path

import (
	"encoding/binary"
	"golang.org/x/sys/unix"
	"testing"
	"unsafe"
)

func TestGROSegmentSize(t *testing.T) {
	oob := make([]byte, unix.CmsgSpace(2))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	h.Level = unix.IPPROTO_UDP
	h.Type = unix.UDP_GRO
	h.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(oob[unix.CmsgLen(0):], 1200)
	if n := udpSegmentSize(oob, true); n != 1200 {
		t.Fatalf("segment=%d", n)
	}
	if n := udpSegmentSize(oob, false); n != 0 {
		t.Fatalf("GRO interpreted as GSO: %d", n)
	}
	if n := udpSegmentSize(oob[:5], true); n != 0 {
		t.Fatal("truncated ancillary accepted")
	}
}
