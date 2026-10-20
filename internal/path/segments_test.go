package path

import (
	"bytes"
	"net"
	"testing"
)

func TestSegmentedWriteFallbackPreservesDatagrams(t *testing.T) {
	var got [][]byte
	write := func(b []byte, _ net.Addr) (int, error) {
		got = append(got, append([]byte(nil), b...))
		return len(b), nil
	}
	n, err := writeSegments([]byte{1, 2, 3, 4, 5}, 2, write)
	if n != 5 || err != nil || len(got) != 3 || !bytes.Equal(got[2], []byte{5}) {
		t.Fatalf("n=%d err=%v datagrams=%v", n, err, got)
	}
}
