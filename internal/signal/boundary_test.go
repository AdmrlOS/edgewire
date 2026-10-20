package signal

import (
	"context"
	"testing"
	"time"
)

func TestCustomerRejectsPacketRelayFrames(t *testing.T) {
	a, b := NewMemPair()
	defer a.Close()
	defer b.Close()
	if err := a.Send(context.Background(), Frame{T: "pkt"}); err == nil {
		t.Fatal("customer accepted packet-relay frame")
	}
	nc := natsConn(t)
	n, err := NewNATS(nc, SideDevice, dev, sid)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	pub, _, _ := Subjects(SideClient, dev, sid)
	// Valid CBOR packet frame must be ignored, not surfaced as an empty ICE frame.
	nc.Publish(pub, []byte{0xa1, 0x61, 't', 0x63, 'p', 'k', 't'})
	c, err := NewNATS(nc, SideClient, dev, sid)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Send(context.Background(), Frame{T: TEOF}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	f, err := n.Recv(ctx)
	if err != nil || f.T != TEOF {
		t.Fatalf("packet frame reached customer: %+v %v", f, err)
	}
}

func TestCustomerRejectsRescueSubjects(t *testing.T) {
	for _, sid := range []string{"ssh_0123456789abcdef0123", "wx_0123456789abcdef0123", "wd_0123456789abcdef0123"} {
		if _, _, err := Subjects(SideClient, dev, sid); err == nil {
			t.Errorf("accepted private sid %q", sid)
		}
	}
}
