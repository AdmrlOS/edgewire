package signal

import (
	"context"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
)

const (
	dev = "dev-1"
	sid = "ew_0123456789abcdef0123"
)

func natsConn(t *testing.T) *nats.Conn {
	t.Helper()
	s, err := natsserver.NewServer(&natsserver.Options{Port: -1, NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go s.Start()
	if !s.ReadyForConnections(10 * time.Second) {
		t.Fatal("nats not ready")
	}
	t.Cleanup(s.Shutdown)
	nc, err := nats.Connect(s.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	return nc
}

func TestSubjects(t *testing.T) {
	p, s, err := Subjects(SideClient, dev, sid)
	if err != nil || p != "cmd.dev-1.ew.ew_0123456789abcdef0123.c2s" || s != "edge.dev-1.ew.ew_0123456789abcdef0123.s2c" {
		t.Fatalf("%q %q %v", p, s, err)
	}
	p2, s2, _ := Subjects(SideDevice, dev, sid)
	if p2 != s || s2 != p {
		t.Fatal("device side must mirror client")
	}
	for _, d := range []string{"", "a.b", "a>", "a*", "a b", "a\n"} {
		if _, _, err := Subjects(SideClient, d, sid); err == nil {
			t.Errorf("device %q accepted", d)
		}
	}
	for _, s := range []string{"", "ew_1", "ew_0123456789abcdef0123.>", "*"} {
		if _, _, err := Subjects(SideClient, dev, s); err == nil {
			t.Errorf("sid %q accepted", s)
		}
	}
}

func TestNATSFramesBothWays(t *testing.T) {
	nc := natsConn(t)
	c, err := NewNATS(nc, SideClient, dev, sid)
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewNATS(nc, SideDevice, dev, sid)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	defer d.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	frames := []Frame{
		{T: TRestart, G: 3, Ufrag: "abcd", Pwd: "pwdpwdpwdpwdpwdpwdpwdp"},
		{T: TCand, G: 3, Cand: "candidate:1 1 udp 2130706431 127.0.0.1 5000 typ host"},
		{T: TPkt, Pkt: []byte{1, 2, 3}},
		{T: TEOF, G: 3},
	}
	for _, f := range frames {
		if err := c.Send(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range frames {
		got, err := d.Recv(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got.T != want.T || got.G != want.G || got.Cand != want.Cand || got.Ufrag != want.Ufrag || string(got.Pkt) != string(want.Pkt) {
			t.Fatalf("frame %d: %+v != %+v", i, got, want)
		}
	}
	// reverse direction, and a client does not see its own frames
	d.Send(ctx, Frame{T: TCand, Cand: "x"})
	if got, err := c.Recv(ctx); err != nil || got.Cand != "x" {
		t.Fatalf("%+v %v", got, err)
	}
	short, c2 := context.WithTimeout(ctx, 200*time.Millisecond)
	defer c2()
	if f, err := c.Recv(short); err == nil {
		t.Fatalf("client received its own frame: %+v", f)
	}
}

func TestNATSGarbageIgnoredAndClose(t *testing.T) {
	nc := natsConn(t)
	d, _ := NewNATS(nc, SideDevice, dev, sid)
	pub, _, _ := Subjects(SideClient, dev, sid)
	nc.Publish(pub, []byte{0xff, 0xff})
	nc.Publish(pub, []byte{0xa0}) // empty map: no t
	c, _ := NewNATS(nc, SideClient, dev, sid)
	c.Send(context.Background(), Frame{T: TEOF})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	f, err := d.Recv(ctx)
	if err != nil || f.T != TEOF {
		t.Fatalf("%+v %v", f, err)
	}
	d.Close()
	if _, err := d.Recv(ctx); err != ErrClosed {
		t.Fatalf("recv after close: %v", err)
	}
	if err := d.Send(ctx, Frame{T: TEOF}); err != ErrClosed {
		t.Fatalf("send after close: %v", err)
	}
	d.Close() // idempotent
}

func TestMemPair(t *testing.T) {
	a, b := NewMemPair()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	a.Send(ctx, Frame{T: TPkt, Pkt: []byte("x")})
	f, err := b.Recv(ctx)
	if err != nil || string(f.Pkt) != "x" {
		t.Fatal(f, err)
	}
	b.Close()
	if _, err := b.Recv(ctx); err != ErrClosed {
		t.Fatal(err)
	}
	if err := b.Send(ctx, Frame{}); err != ErrClosed {
		t.Fatal(err)
	}
}

func TestOpenReplyRoundTrip(t *testing.T) {
	in := OpenReply{OK: false, Code: 10, Reason: "busy", ICE: ICEInfo{Candidates: []string{}}}
	b, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out OpenReply
	if err := cbor.Unmarshal(b, &out); err != nil || out.Code != 10 || out.Reason != "busy" || out.OK {
		t.Fatalf("%+v %v", out, err)
	}
}
