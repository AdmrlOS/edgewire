package session

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/accounting"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

func TestFECUsageAfterRecoveryAndDuplicateSuppression(t *testing.T) {
	pays := new(accounting.Counters)
	cp, _ := testkit.MemPair(t)
	c := &Conn{cfg: Config{Path: cp, Payload: pays}, role: identity.RoleDevice}
	f := c.newFlow(7, "udp", Normal)
	if err := f.enableFEC(FECSpec{K: 2, Coder: "xor"}, time.Second); err != nil {
		t.Fatal(err)
	}
	defer f.shut()
	delivered := ServiceDelivery(f)
	var frames [][]byte
	tx := newFECTx(2, xorCoder{})
	for _, p := range [][]byte{[]byte("ab"), []byte("cde")} {
		if err := tx.send(7, p, func(b []byte) error {
			_, n, _ := readVarint(b)
			frames = append(frames, append([]byte(nil), b[n:]...))
			return nil
		}, func() {}); err != nil {
			t.Fatal(err)
		}
	}
	// Lose the first data frame, duplicate the second, then deliver parity twice.
	for _, i := range []int{1, 1, 2, 2} {
		f.onDatagram(frames[i])
	}
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		p, err := f.Recv(ctx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if pays.Total(false) != uint64(i*2) && i == 0 {
			t.Fatal("charged before service write")
		}
		delivered(len(p))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := f.Recv(ctx); err == nil {
		t.Fatal("duplicate delivered")
	}
	if pays.Total(false) != 5 || pays.Total(true) != 0 || c.fecRecov.Load() != 1 {
		t.Fatalf("payload=%+v recovered=%d", pays, c.fecRecov.Load())
	}
}

func TestDatagramBudgetDropIsNotUsage(t *testing.T) {
	p := mustPair(t, pairOpts{})
	f := p.dev.newFlow(42, "udp", Normal)
	// An isolated scheduler has an active contender holding the entire round.
	f.c = &Conn{cfg: p.dev.cfg, sched: newSched(make(chan struct{}))}
	f.c.sched.slow.Store(true)
	f.c.sched.writers.Store(1)
	f.ent = schedEntry{w: 4, reg: true, last: time.Now()}
	blocker := &schedEntry{w: 1, credit: schedRound, inWrite: 1, reg: true, last: time.Now()}
	f.c.sched.set[blocker] = struct{}{}
	f.c.sched.set[&f.ent] = struct{}{}
	if err := f.Send(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	if f.c.sched.dgDropped.Load() != 1 {
		t.Fatal("expected budget drop")
	}
	if p.dev.Stats().AppTx != 0 {
		t.Fatal("locally dropped datagram counted")
	}
}

func TestServiceDeliveryCountsOnlySuccessfulWrites(t *testing.T) {
	p := mustPair(t, pairOpts{})
	ready := make(chan *Stream, 1)
	go func() {
		c, _, err := p.dev.AcceptStream(context.Background())
		if err != nil {
			return
		}
		s := c.(*Stream)
		delivered := ServiceDelivery(s)
		if s.Ack() != nil {
			return
		}
		b := make([]byte, 10)
		if _, err := io.ReadFull(s, b); err != nil {
			return
		}
		// The service accepts a partial write and then fails: buffered bytes are not usage.
		delivered(3)
		ready <- s
	}()
	s, err := p.cli.OpenStream(ctx10(t), "echo")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write(make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("delivery stalled")
	}
	if got := p.dev.Stats().AppRx; got != 3 {
		t.Fatalf("app_rx = %d, want only 3 service-accepted bytes", got)
	}
}

type meterVnetPath struct {
	net.PacketConn
	remote net.Addr
	events chan path.Event
}

func (p *meterVnetPath) WriteTo(b []byte, _ net.Addr) (int, error) {
	return p.PacketConn.WriteTo(b, p.remote)
}
func (p *meterVnetPath) ReadFrom(b []byte) (int, net.Addr, error) {
	n, _, err := p.PacketConn.ReadFrom(b)
	return n, path.VirtualRemote(), err
}
func (p *meterVnetPath) Path() path.Info           { return path.Info{Kind: path.Direct} }
func (p *meterVnetPath) Events() <-chan path.Event { return p.events }

func TestReliablePayloadUnderPacketLoss(t *testing.T) {
	var loss *lossyPath
	vnet := testkit.NewNetChange(t)
	p := mustPair(t, pairOpts{paths: func(t testing.TB) (path.PathConn, path.PathConn) {
		cp, err := vnet.Cli.ListenPacket("udp4", "10.0.0.2:5000")
		if err != nil {
			t.Fatal(err)
		}
		dp, err := vnet.Dev.ListenPacket("udp4", "10.0.0.9:5000")
		if err != nil {
			t.Fatal(err)
		}
		cli := &meterVnetPath{PacketConn: cp, remote: dp.LocalAddr(), events: make(chan path.Event)}
		dev := &meterVnetPath{PacketConn: dp, remote: cp.LocalAddr(), events: make(chan path.Event)}
		loss = &lossyPath{PathConn: dev, minLen: 900, period: 5, drop: map[int]bool{0: true}}
		return cli, path.NewMeter(loss)
	}, devMod: func(c *Config) { c.Meter = c.Path.(*path.MeterConn) }})
	go echoServer(p.dev)
	s, err := p.cli.OpenStream(ctx10(t), "echo")
	if err != nil {
		t.Fatal(err)
	}
	loss.on.Store(true)
	payload := make([]byte, 128<<10)
	done := make(chan error, 1)
	go func() { _, err := s.Write(payload); done <- err }()
	if _, err := io.ReadFull(s, make([]byte, len(payload))); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	st := p.dev.Stats()
	if loss.dropped.Load() == 0 {
		t.Fatal("no packets lost")
	}
	if st.AppTx != uint64(len(payload)) || st.AppRx != uint64(len(payload)) {
		t.Fatalf("payload totals: %+v", st)
	}
	if st.WireTx[path.Direct] <= st.AppTx || st.WireRx[path.Direct] <= st.AppRx {
		t.Fatalf("wire counters should exceed payload: %+v", st)
	}
}
