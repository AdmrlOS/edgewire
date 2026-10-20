package session

import (
	"errors"
	"github.com/AdmrlOS/quic-go"
	"testing"
)

func TestDeadlineMaxMessageSizeUsesPathLimit(t *testing.T) {
	p := mustPair(t, pairOpts{})
	var size *quic.DatagramTooLargeError
	if err := p.cli.q.SendDatagram(make([]byte, 65536)); !errors.As(err, &size) {
		t.Fatalf("limit query: %v", err)
	}
	f := p.cli.newFlow(37, "udp", Normal)
	f.enableDeadline(FlowOpen{DlMs: 50, DlTr: "datagram", DlWin: 256})
	defer f.shut()
	want := int(size.MaxDatagramPayloadSize) - 10
	if f.MaxMessageSize() != want {
		t.Fatalf("size=%d want=%d", f.MaxMessageSize(), want)
	}
	if err := f.Send(make([]byte, want+1)); code(err) != MessageTooLarge {
		t.Fatalf("oversize: %v", err)
	}
}
