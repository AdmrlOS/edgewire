package session

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

// msgEcho accepts message streams and echoes each frame back.
func msgEcho(c *Conn, got chan<- int) {
	for {
		s, _, err := c.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go func() {
			ms := s.(MessageStream)
			for {
				p, err := ms.RecvMessage()
				if err != nil {
					_ = ms.CloseWrite()
					return
				}
				if got != nil {
					got <- len(p)
				}
				if ms.SendMessage(p) != nil {
					return
				}
			}
		}()
	}
}

// spec/wire.md 7.2: boundaries kept, zero-length allowed, max size, order.
func TestMessageStreamBoundariesAndOrder(t *testing.T) {
	p := mustPair(t, pairOpts{})
	go msgEcho(p.dev, nil)
	ms, err := OpenMessageStream(ctx10(t), p.cli, "udp")
	if err != nil {
		t.Fatal(err)
	}
	sizes := []int{1, 0, 63, 64, 16383, 16384, 1200, MaxMessage, 5}
	go func() {
		for i, n := range sizes {
			if err := ms.SendMessage(bytes.Repeat([]byte{byte(i + 1)}, n)); err != nil {
				t.Error(err)
			}
		}
		_ = ms.CloseWrite()
	}()
	for i, n := range sizes {
		m, err := ms.RecvMessage()
		if err != nil {
			t.Fatalf("msg %d: %v", i, err)
		}
		if !bytes.Equal(m, bytes.Repeat([]byte{byte(i + 1)}, n)) {
			t.Fatalf("msg %d: len %d, want %d", i, len(m), n)
		}
	}
	if _, err := ms.RecvMessage(); err != io.EOF {
		t.Fatalf("after FIN: %v", err)
	}
}

func TestMessageStreamTooLarge(t *testing.T) {
	p := mustPair(t, pairOpts{})
	got := make(chan int, 4)
	go msgEcho(p.dev, got)
	ms, err := OpenMessageStream(ctx10(t), p.cli, "udp")
	if err != nil {
		t.Fatal(err)
	}
	// Sender refuses locally and counts nothing.
	if err := ms.SendMessage(make([]byte, MaxMessage+1)); code(err) != MessageTooLarge {
		t.Fatalf("send: %v", err)
	}
	// A hostile frame length resets the stream with 0x101.
	st := ms.(*MsgStream)
	if _, err := st.qs.Write(AppendVarint(nil, MaxMessage+1)); err != nil {
		t.Fatal(err)
	}
	_ = ms.(*MsgStream).Stream.qs.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = ms.RecvMessage()
	if code(err) != MessageTooLarge {
		t.Fatalf("recv after oversize frame: %v", err)
	}
	if _, err := st.Read(make([]byte, 1)); err == nil {
		t.Fatal("raw read must fail")
	}
}

// reliability.md 4: no loss under backpressure; a stalled receiver blocks the
// sender instead of dropping.
func TestMessageStreamBackpressureNoLoss(t *testing.T) {
	p := mustPair(t, pairOpts{})
	srv := make(chan MessageStream, 1)
	go func() {
		s, _, err := p.dev.AcceptStream(context.Background())
		if err == nil {
			_ = s.(*MsgStream).Ack()
			srv <- s.(MessageStream)
		}
	}()
	ms, err := OpenMessageStream(ctx10(t), p.cli, "udp")
	if err != nil {
		t.Fatal(err)
	}
	dv := <-srv
	const n = 400
	msg := make([]byte, 60000) // 24 MB total: far above the stream window
	sent := make(chan int, n)
	go func() {
		for i := 0; i < n; i++ {
			msg[0], msg[1] = byte(i), byte(i>>8)
			if ms.SendMessage(msg) != nil {
				return
			}
			sent <- i
		}
	}()
	time.Sleep(500 * time.Millisecond) // the receiver reads nothing
	if len(sent) >= n {
		t.Fatalf("sender was never blocked: %d sent with no reader", len(sent))
	}
	for i := 0; i < n; i++ {
		m, err := dv.RecvMessage()
		if err != nil {
			t.Fatal(err)
		}
		if int(m[0])|int(m[1])<<8 != i || len(m) != len(msg) {
			t.Fatalf("message %d out of order or damaged", i)
		}
	}
}

func TestMessageStreamMeteringCountsPayloadOnly(t *testing.T) {
	p := mustPair(t, pairOpts{})
	go msgEcho(p.dev, nil)
	ms, err := OpenMessageStream(ctx10(t), p.cli, "udp")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := ms.SendMessage(make([]byte, 100)); err != nil {
			t.Fatal(err)
		}
		if _, err := ms.RecvMessage(); err != nil {
			t.Fatal(err)
		}
	}
	_ = ms.SendMessage(make([]byte, MaxMessage+1)) // refused: not counted
	st := p.dev.Stats()
	if st.AppRx != 300 || st.AppTx != 300 {
		t.Fatalf("device app rx/tx = %d/%d, want 300/300", st.AppRx, st.AppTx)
	}
}

func TestRawIOOnMessageStreamFails(t *testing.T) {
	p := mustPair(t, pairOpts{})
	go msgEcho(p.dev, nil)
	c, err := p.cli.OpenStream(ctx10(t), "udp", WithMessageMode())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("x")); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("raw write: %v", err)
	}
}

// The reliability seam: parameters validated per class, classes not yet
// implemented refused with 13, tcp always refused.
func TestAdmitRelSeam(t *testing.T) {
	for _, c := range []struct {
		name  string
		o     FlowOpen
		proto string
		want  ErrorCode
	}{
		{"lossy", FlowOpen{Rel: RelLossy, LossPPM: 1000000}, ProtoUDP, OK},
		{"lossy to tcp", FlowOpen{Rel: RelLossy}, ProtoTCP, RelUnsupported},
		{"lossy with deadline fields", FlowOpen{Rel: RelLossy, DlMs: 5}, ProtoUDP, RelUnsupported},
		{"lossy ppm out of range", FlowOpen{Rel: RelLossy, LossPPM: 1000001}, ProtoUDP, RelUnsupported},
		{"deadline stream", FlowOpen{Rel: RelDeadline, DlMs: 50, DlTr: "stream"}, ProtoUDP, OK},
		{"deadline with lossy fields", FlowOpen{Rel: RelDeadline, DlMs: 50, LatMs: 1}, ProtoUDP, RelUnsupported},
		{"unknown class", FlowOpen{Rel: "reliable"}, ProtoUDP, RelUnsupported},
		{"empty class", FlowOpen{}, ProtoUDP, RelUnsupported},
	} {
		if got := admitRel(c.o, c.proto); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if !validRelParams(FlowOpen{Rel: RelDeadline, DlMs: 50, DlTr: "stream", DlWin: 256}) ||
		validRelParams(FlowOpen{Rel: RelDeadline, DlMs: 50, DlWin: 255}) ||
		validRelParams(FlowOpen{Rel: RelDeadline, DlMs: 50, DlWin: 65537}) ||
		validRelParams(FlowOpen{Rel: RelDeadline, DlMs: 50, DlTr: "x"}) ||
		validRelParams(FlowOpen{Rel: RelDeadline}) {
		t.Fatal("deadline parameter validation")
	}
}

// wire.md 7.4: the header (kind, flow id) is parsed; unknown kind, unknown
// flow and a truncated header are refused with STOP_SENDING 0x100 and counted.
func TestUniStreamHeaderRefusals(t *testing.T) {
	p := mustPair(t, pairOpts{})
	cases := [][]byte{
		{0x02, 0x01, 'x'},       // unknown kind
		{0x01, 0x05, 'x'},       // deadline kind, flow not open
		{0x01},                  // header cut off, then FIN
		{0x7f, 0xff, 0xff, 0x0}, // two-byte varint kind, unknown
	}
	for i, hdr := range cases {
		us, err := p.cli.q.OpenUniStreamSync(ctx10(t))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = us.Write(hdr)
		_ = us.Close()
		_ = i
	}
	deadline := time.Now().Add(5 * time.Second)
	for p.dev.Stats().UniRefused != uint64(len(cases)) {
		if time.Now().After(deadline) {
			t.Fatalf("refused %d of %d", p.dev.Stats().UniRefused, len(cases))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := p.cli.writeCtrl(Msg{T: MsgFlowStats, FlowStats: &FlowStats{FlowID: 1}}); err != nil {
		t.Fatal(err)
	}
	for p.dev.Stats().FlowReports != 1 {
		if time.Now().After(deadline) {
			t.Fatal("flow_stats not counted")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
