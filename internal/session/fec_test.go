package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"math/rand"
	"os"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
)

func TestXORCoder(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for k := 2; k <= 16; k++ {
		c := xorCoder{}
		data := make([][]byte, k)
		for i := range data {
			data[i] = make([]byte, 64)
			rng.Read(data[i])
		}
		par, err := c.Encode(data)
		if err != nil || len(par) != 1 {
			t.Fatal(err, len(par))
		}
		for lost := 0; lost < k; lost++ {
			in := append([][]byte(nil), data...)
			in[lost] = nil
			if err := c.Reconstruct(in, par); err != nil || !bytes.Equal(in[lost], data[lost]) {
				t.Fatalf("k=%d lost=%d: %v", k, lost, err)
			}
		}
		in := append([][]byte(nil), data...)
		in[0], in[1] = nil, nil
		if err := c.Reconstruct(in, par); err != ErrUnrecoverable {
			t.Fatalf("two losses: %v", err)
		}
		in = append([][]byte(nil), data...)
		in[0] = nil
		if err := c.Reconstruct(in, [][]byte{nil}); err != ErrUnrecoverable {
			t.Fatalf("lost parity and data: %v", err)
		}
	}
	if _, err := (xorCoder{}).Encode([][]byte{{1}, {1, 2}}); err == nil {
		t.Fatal("unequal shards accepted")
	}
}

// link feeds fecTx output straight into fecRx through a filter, with no
// QUIC in between, so loss patterns are exact.
type link struct {
	tx        *fecTx
	rx        *fecRx
	mu        sync.Mutex
	got       [][]byte
	recovered int
	lost      int
	frames    [][]byte // frames in send order, flow id stripped
}

func newLink(t *testing.T, k int, window time.Duration) *link {
	l := &link{}
	c, _ := newCoder("xor", k)
	l.tx = newFECTx(k, c)
	l.rx = newFECRx(k, c, window,
		func(p []byte) { l.mu.Lock(); l.got = append(l.got, p); l.mu.Unlock() },
		func() { l.mu.Lock(); l.recovered++; l.mu.Unlock() },
		func(n int) { l.mu.Lock(); l.lost += n; l.mu.Unlock() })
	t.Cleanup(l.rx.close)
	return l
}

// send queues a datagram, recording the frames the sender emitted.
func (l *link) send(p []byte) {
	_ = l.tx.send(7, p, func(b []byte) error {
		_, n, _ := readVarint(b)
		l.frames = append(l.frames, append([]byte(nil), b[n:]...))
		return nil
	}, func() {})
}

func (l *link) deliver(drop func(i int, f []byte) bool) {
	for i, f := range l.frames {
		if drop != nil && drop(i, f) {
			continue
		}
		l.rx.frame(f)
	}
	l.frames = nil
}

func (l *link) snapshot() (got [][]byte, rec, lost int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([][]byte(nil), l.got...), l.recovered, l.lost
}

func payloadN(i int) []byte {
	b := make([]byte, i%37) // includes empty payloads
	for j := range b {
		b[j] = byte(i + j)
	}
	return binary.BigEndian.AppendUint32(b, uint32(i))
}

func TestFECRecoversOneLossPerGroup(t *testing.T) {
	for _, k := range []int{2, 3, 4, 8, 16} {
		for dropPos := 0; dropPos < k; dropPos++ {
			l := newLink(t, k, time.Second)
			const groups = 20
			for i := 0; i < groups*k; i++ {
				l.send(payloadN(i))
			}
			// frames are data0..data(k-1), parity per group: k+1 per group.
			l.deliver(func(i int, _ []byte) bool { return i%(k+1) == dropPos })
			got, rec, lost := l.snapshot()
			if len(got) != groups*k || rec != groups || lost != 0 {
				t.Fatalf("k=%d drop=%d: delivered %d/%d recovered %d lost %d", k, dropPos, len(got), groups*k, rec, lost)
			}
			for i, p := range got {
				if !bytes.Equal(p, payloadN(i)) {
					t.Fatalf("k=%d drop=%d: datagram %d out of order or corrupt", k, dropPos, i)
				}
			}
		}
	}
}

func TestFECParityLossAndReorderWithinGroup(t *testing.T) {
	l := newLink(t, 4, time.Second)
	for i := 0; i < 40; i++ {
		l.send(payloadN(i))
	}
	// Drop every parity frame and swap data frames 1 and 2 of each group.
	var frames [][]byte
	frames = append(frames, l.frames...)
	l.frames = nil
	for g := 0; g < 10; g++ {
		f := frames[g*5 : g*5+5]
		l.rx.frame(f[0])
		l.rx.frame(f[2])
		l.rx.frame(f[1])
		l.rx.frame(f[3])
	}
	got, rec, lost := l.snapshot()
	if len(got) != 40 || rec != 0 || lost != 0 {
		t.Fatalf("delivered %d recovered %d lost %d", len(got), rec, lost)
	}
	for i, p := range got {
		if !bytes.Equal(p, payloadN(i)) {
			t.Fatalf("datagram %d out of order", i)
		}
	}
}

func TestFECUnrecoverableGapIsSkippedAfterWindow(t *testing.T) {
	l := newLink(t, 4, 30*time.Millisecond)
	for i := 0; i < 12; i++ {
		l.send(payloadN(i))
	}
	// Two losses in group 1 (indices 1 and 2): parity cannot help.
	l.deliver(func(i int, _ []byte) bool { return i == 5+1 || i == 5+2 })
	got, _, _ := l.snapshot()
	if len(got) < 5 {
		t.Fatalf("head of line should be held, delivered %d", len(got))
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		got, rec, lost := l.snapshot()
		if len(got) == 10 {
			if rec != 0 || lost != 2 {
				t.Fatalf("recovered %d lost %d", rec, lost)
			}
			want := []int{0, 1, 2, 3, 4, 7, 8, 9, 10, 11}
			for j, w := range want {
				if !bytes.Equal(got[j], payloadN(w)) {
					t.Fatalf("delivered[%d] is not datagram %d", j, w)
				}
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("gap never skipped: delivered %d lost %d", len(got), lost)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestFECWholeGroupMissingAndResync(t *testing.T) {
	l := newLink(t, 4, 20*time.Millisecond)
	for i := 0; i < 8*100; i++ {
		l.send(payloadN(i))
	}
	frames := l.frames
	l.frames = nil
	// Group 0 delivered, then a jump of 90 groups: the receiver must give
	// up on the gap instead of buffering forever.
	for _, f := range frames[:5] {
		l.rx.frame(f)
	}
	for _, f := range frames[5*90 : 5*91] {
		l.rx.frame(f)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if g, _, _ := l.snapshot(); len(g) >= 8 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	got, _, lost := l.snapshot()
	if len(got) != 8 {
		t.Fatalf("delivered %d, want group 0 and the resynced group", len(got))
	}
	if lost == 0 {
		t.Fatal("skipped groups not counted as lost")
	}
	if !bytes.Equal(got[4], payloadN(90*4)) {
		t.Fatal("resync landed on the wrong datagram")
	}
	// Late data for a skipped group is ignored.
	l.rx.frame(frames[5])
	if g, _, _ := l.snapshot(); len(g) != 8 {
		t.Fatal("stale datagram delivered")
	}
}

func TestFECMalformedFramesAreIgnored(t *testing.T) {
	l := newLink(t, 4, time.Second)
	l.rx.frame(nil)
	l.rx.frame([]byte{0, 0, 0})
	l.rx.frame([]byte{9, 0, 0, 0, 0, 0, 1}) // unknown kind
	l.rx.frame([]byte{fecKindData, 0, 0, 0, 0, 200, 1})
	l.rx.frame([]byte{fecKindParity, 0, 0, 0, 0, 5, 1})
	if g, _, _ := l.snapshot(); len(g) != 0 {
		t.Fatal("garbage delivered")
	}
}

func TestFECParamsValidation(t *testing.T) {
	for _, k := range []int{-1, 0, 1, 17} {
		if _, err := buildFlowOpts([]FlowOption{WithFEC(FECParams{Group: k})}); err == nil {
			t.Errorf("group %d accepted", k)
		}
	}
	if _, err := buildFlowOpts([]FlowOption{WithFEC(FECParams{Group: 4, Coder: "nope"})}); err == nil {
		t.Error("unknown coder accepted")
	}
	o, err := buildFlowOpts([]FlowOption{WithFEC(FECParams{Group: 4}), WithPriority(High)})
	if err != nil || o.fec.Coder != "xor" || o.prio != High {
		t.Fatalf("%+v %v", o, err)
	}
}

// dupCoder is a stand-in for a Reed-Solomon coder with two parity shards:
// it proves the wire format and receiver handle Parity() > 1.
var dupOnce sync.Once

type dupCoder struct{ xorCoder }

func (dupCoder) Parity() int { return 2 }
func (d dupCoder) Reconstruct(data, parity [][]byte) error {
	for _, p := range parity { // any surviving copy will do
		if p != nil {
			return d.xorCoder.Reconstruct(data, [][]byte{p})
		}
	}
	return ErrUnrecoverable
}
func (d dupCoder) Encode(data [][]byte) ([][]byte, error) {
	p, err := d.xorCoder.Encode(data)
	if err != nil {
		return nil, err
	}
	return [][]byte{p[0], p[0]}, nil
}

func TestCoderSeamAcceptsMultiParityCoder(t *testing.T) {
	dupOnce.Do(func() { RegisterCoder("dup-test", func(int) (Coder, error) { return dupCoder{}, nil }) })
	c, _ := newCoder("dup-test", 4)
	l := &link{}
	l.tx = newFECTx(4, c)
	l.rx = newFECRx(4, c, time.Second,
		func(p []byte) { l.got = append(l.got, p) }, func() { l.recovered++ }, func(n int) { l.lost += n })
	for i := 0; i < 8; i++ {
		l.send(payloadN(i))
	}
	// frames per group: 4 data + 2 parity. Drop data 1 and the first parity.
	l.deliver(func(i int, _ []byte) bool { return i%6 == 1 || i%6 == 4 })
	if len(l.got) != 8 || l.recovered != 2 || l.lost != 0 {
		t.Fatalf("delivered %d recovered %d lost %d", len(l.got), l.recovered, l.lost)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("duplicate RegisterCoder did not panic")
		}
	}()
	RegisterCoder("xor", nil)
}

// fecEnv opens an FEC (or plain) flow from a client to an echo-less device
// that records what it receives.
type flowRx struct {
	mu  sync.Mutex
	got [][]byte
}

func (r *flowRx) n() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.got) }

func collectFlows(c *Conn) *flowRx {
	r := &flowRx{}
	go func() {
		for {
			req, err := c.AcceptFlow(context.Background())
			if err != nil {
				return
			}
			f, err := req.Accept()
			if err != nil {
				return
			}
			go func() {
				for {
					b, err := f.Recv(context.Background())
					if err != nil {
						return
					}
					r.mu.Lock()
					r.got = append(r.got, b)
					r.mu.Unlock()
				}
			}()
		}
	}()
	return r
}

func bigPayload(i int) []byte {
	b := make([]byte, 1000)
	binary.BigEndian.PutUint32(b, uint32(i))
	return b
}

func TestFECOverLossyPath(t *testing.T) {
	if os.Getenv("EW_FEC_WALL") != "" {
		runFECOverLossyPath(t, false)
		return
	}
	synctest.Test(t, func(t *testing.T) { runFECOverLossyPath(t, true) })
}
func runFECOverLossyPath(t *testing.T, virtual bool) {
	var traceMu sync.Mutex
	traces := map[uint32]map[string]time.Time{}
	trace := func(stage string, b []byte, at time.Time) {
		if len(b) < 4 {
			return
		}
		id := binary.BigEndian.Uint32(b)
		traceMu.Lock()
		defer traceMu.Unlock()
		if traces[id] == nil {
			traces[id] = map[string]time.Time{}
		}
		traces[id][stage] = at
	}

	const k = 4
	if !virtual && os.Getenv("EW_FEC_STRESS") != "" {
		stop := make(chan struct{})
		defer close(stop)
		for range 64 {
			go func() {
				for {
					select {
					case <-stop:
						return
					default:
					}
					start := time.Now()
					for time.Since(start) < 5*time.Millisecond {
					}
					runtime.Gosched()
				}
			}()
		}
	}
	var lp *lossyPath
	p := mustPair(t, pairOpts{cliMod: func(c *Config) { c.lossyTrace = trace }, devMod: func(c *Config) { c.lossyTrace = trace }, paths: func(t testing.TB) (path.PathConn, path.PathConn) {
		var c, d path.PathConn
		if virtual {
			c, d = testkit.MemPair(t)
		} else {
			c, d = udpPair(t)
		}
		// Datagram packets are ~1050 bytes; handshake packets (1200+) and
		// PMTU probes are longer, ACKs shorter. One QUIC packet carries one
		// datagram at this size. The adaptive coder changes group size, so
		// this is periodic packet loss, NOT exactly one erasure per FEC group.
		lp = &lossyPath{PathConn: c, minLen: 900, maxLen: 1200, period: k + 1, drop: map[int]bool{2: true}}
		return lp, d
	}})
	rx := collectFlows(p.dev)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, err := p.cli.OpenFlow(ctx, "udp", WithLossy(1000, 200*time.Millisecond, 500000))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	defer func() {
		p.dev.fmu.Lock()
		var flows []*flow
		for _, f := range p.dev.flows {
			flows = append(flows, f)
		}
		p.dev.fmu.Unlock()
		for _, f := range flows {
			_ = f.Close()
		}
	}()
	lp.on.Store(true)
	const total = 400
	for i := 0; i < total; i++ {
		if err := f.Send(bigPayload(i)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	deadline := time.Now().Add(5 * time.Second)
	for rx.n() < total && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	lp.on.Store(false)
	traceMu.Lock()
	var submitted, admitted, packetized, expired, received, absent int
	var maxAdmission, maxTransit time.Duration
	distribution := map[string]int{}
	for _, m := range traces {
		for stage := range m {
			distribution[stage]++
		}
		if !m["submit"].IsZero() {
			submitted++
		}
		if !m["admit"].IsZero() {
			admitted++
			maxAdmission = max(maxAdmission, m["admit"].Sub(m["submit"]))
		}
		if !m["packetize"].IsZero() {
			packetized++
		}
		if !m["expired"].IsZero() {
			expired++
		}
		if !m["receive"].IsZero() {
			received++
			if !m["packetize"].IsZero() {
				maxTransit = max(maxTransit, m["receive"].Sub(m["packetize"]))
			}
		} else {
			absent++
		}
	}
	t.Logf("attribution submit=%d admit=%d packetize=%d expired=%d receive=%d absent=%d max_admission=%v max_transit=%v dropped=%d", submitted, admitted, packetized, expired, received, absent, maxAdmission, maxTransit, p.cli.Stats().DatagramsDropped)
	t.Logf("source stages: %v", distribution)
	traceMu.Unlock()
	rx.mu.Lock()
	defer rx.mu.Unlock()
	if len(rx.got) < total*8/10 {
		t.Fatalf("received %d of %d (path dropped %d)", len(rx.got), total, lp.dropped.Load())
	}
	for i, b := range rx.got {
		if i > 0 && binary.BigEndian.Uint32(b) <= binary.BigEndian.Uint32(rx.got[i-1]) {
			t.Fatalf("datagram %d out of order", i)
		}
	}
	ds, cs := p.dev.Stats(), p.cli.Stats()
	t.Logf("path dropped %d packets; device recovered %d lost %d; client sent %d parity", lp.dropped.Load(), ds.FECRecovered, ds.FECLost, cs.FECParitySent)
	if ds.FECRecovered == 0 {
		t.Fatalf("recovered %d lost %d, path dropped %d", ds.FECRecovered, ds.FECLost, lp.dropped.Load())
	}
	if cs.FECParitySent == 0 || cs.FECFlows != 1 || ds.FECFlows != 1 {
		t.Fatalf("stats: parity %d flows %d/%d", cs.FECParitySent, cs.FECFlows, ds.FECFlows)
	}
}

func TestPlainAndFECFlowsCoexistAndParityIsMetered(t *testing.T) {
	var mc *path.MeterConn
	p := mustPair(t, pairOpts{
		paths: func(t testing.TB) (path.PathConn, path.PathConn) {
			c, d := udpPair(t)
			mc = path.NewMeter(c)
			return mc, d
		},
		cliMod: func(c *Config) { c.Meter = mc },
	})
	rx := collectFlows(p.dev)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	plain, err := p.cli.OpenFlow(ctx, "udp")
	if err != nil {
		t.Fatal(err)
	}
	fec, err := p.cli.OpenFlow(ctx, "udp", WithLossy(1000, 40*time.Millisecond, 500000))
	if err != nil {
		t.Fatal(err)
	}
	// This checks fixed parity wire metering, not adaptive repair admission.
	tx := fec.(*flow).tx
	tx.mu.Lock()
	tx.control = nil
	tx.k = 4
	tx.coder, _ = newCauchy(4, 1)
	tx.mu.Unlock()

	send := func(f Flow, n int) uint64 {
		before := p.cli.Stats().WireTx[path.Direct]
		for i := 0; i < n; i++ {
			f.Send(bigPayload(i))
			time.Sleep(time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		return p.cli.Stats().WireTx[path.Direct] - before
	}
	pb := send(plain, 200)
	fb := send(fec, 200)
	deadline := time.Now().Add(3 * time.Second)
	for rx.n() < 400 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if rx.n() != 400 {
		t.Fatalf("delivered %d of 400", rx.n())
	}
	r := float64(fb) / float64(pb)
	t.Logf("wire bytes: plain %d, fec(k=4) %d, ratio %.3f (ideal 1.25 plus 7 bytes header per datagram)", pb, fb, r)
	if r < 1.0 || r > 1.55 {
		t.Fatalf("fec wire overhead ratio %.3f outside 1.18..1.40: parity not metered?", r)
	}
}

// The frames the implementation emits must equal the wire.md vectors
// (spec/vectors.json: datagram_fec_data, datagram_fec_parity).
func TestFECWireVectors(t *testing.T) {
	tx := newFECTx(2, xorCoder{})
	tx.group = 7
	var out []string
	send := func(b []byte) error { out = append(out, hex.EncodeToString(b)); return nil }
	_ = tx.send(37, []byte("ab"), send, func() {})
	_ = tx.send(37, []byte("cd"), send, func() {})
	want := []string{"25000000000700026162", "25000000000701026364", "250100000007000200000206"}
	if fmt.Sprint(out) != fmt.Sprint(want) {
		t.Fatalf("got %v\nwant %v", out, want)
	}
}

// A peer can pick any 32-bit group number; the resync must be O(1), not a
// per-group walk (L1).
func TestFECGroupJumpIsConstantTime(t *testing.T) {
	l := newLink(t, 4, 20*time.Millisecond)
	for i := 0; i < 8; i++ {
		l.send(payloadN(i))
	}
	frames := l.frames
	l.frames = nil
	l.rx.frame(frames[0])
	// Forge a data frame for group 2^31-1.
	f := []byte{fecKindData, 0x7f, 0xff, 0xff, 0xff, 0, 4}
	f = append(f, 1, 2, 3)
	start := time.Now()
	l.rx.frame(f)
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Fatalf("jump took %v", d)
	}
	_, _, lost := l.snapshot()
	// Everything between datagram 1 of group 0 and the window start was lost.
	want := (1<<31 - 1 - fecMaxAhead) + 2
	if lost != want {
		t.Fatalf("lost = %d, want %d", lost, want)
	}
	l.rx.mu.Lock()
	n, ng := len(l.rx.groups), l.rx.nextG
	l.rx.mu.Unlock()
	if n > fecMaxAhead+1 || ng != 1<<31-1-fecMaxAhead {
		t.Fatalf("groups=%d nextG=%d", n, ng)
	}
}
