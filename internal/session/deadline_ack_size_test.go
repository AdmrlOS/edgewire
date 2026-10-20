package session

import "testing"

// reliability.md 5.4.1's informal <80-byte estimate must not reject valid W=65536 ACKs.
func TestReliability541MaximumWindowAck(t *testing.T) {
	a := deadlineAck{}
	for i := uint32(0); i < 16; i++ {
		a.Ranges = append(a.Ranges, deadlineRange{60000 + 2*i, 1})
	}
	b, err := a.appendTo(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 86 {
		t.Fatalf("ACK body bytes %d", len(b))
	}
	frame := append(appendVarint(nil, (1<<62)-1), b...)
	if len(frame) != 94 {
		t.Fatalf("flow datagram bytes %d", len(frame))
	}
	if _, err := parseDeadlineAck(b, 65536); err != nil {
		t.Fatal(err)
	}
}
