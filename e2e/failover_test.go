package e2e

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/client"
	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/path"
	"github.com/AdmrlOS/edgewire/server"
	"github.com/AdmrlOS/edgewire/session"
	"github.com/AdmrlOS/edgewire/signal"
)

// eventLog collects session events for assertions.
type eventLog struct {
	mu sync.Mutex
	ev []session.Event
}

func watch(s session.Session) *eventLog {
	l := &eventLog{}
	go func() {
		for e := range s.Events() {
			l.mu.Lock()
			l.ev = append(l.ev, e)
			l.mu.Unlock()
		}
	}()
	return l
}

func (l *eventLog) has(t session.EventType) (session.Event, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.ev {
		if e.Type == t {
			return e, true
		}
	}
	return session.Event{}, false
}

// inflight is a long-lived echo stream that checks every block comes back
// intact and in order, across whatever happens to the path underneath.
type inflight struct {
	n    atomic.Int64
	err  atomic.Value // error
	stop chan struct{}
	wg   sync.WaitGroup
}

func startInflight(t *testing.T, s session.Session, target string) *inflight {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := s.OpenStream(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	f := &inflight{stop: make(chan struct{})}
	fail := func(err error) { f.err.CompareAndSwap(nil, err) }
	f.wg.Add(2)
	go func() { // writer
		defer f.wg.Done()
		blk := make([]byte, 1024)
		for i := uint64(0); ; i++ {
			select {
			case <-f.stop:
				c.(*session.Stream).CloseWrite()
				return
			default:
			}
			binary.BigEndian.PutUint64(blk, i)
			if _, err := c.Write(blk); err != nil {
				fail(fmt.Errorf("write block %d: %w", i, err))
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	go func() { // reader
		defer f.wg.Done()
		blk := make([]byte, 1024)
		for i := uint64(0); ; i++ {
			if _, err := io.ReadFull(c, blk); err != nil {
				if err == io.EOF {
					return
				}
				fail(fmt.Errorf("read block %d: %w", i, err))
				return
			}
			if got := binary.BigEndian.Uint64(blk); got != i {
				fail(fmt.Errorf("block %d came back as %d", i, got))
				return
			}
			f.n.Store(int64(i) + 1)
		}
	}()
	return f
}

// progressed waits for at least min more echoed blocks than before.
func (f *inflight) progressed(t *testing.T, min int64, within time.Duration) {
	t.Helper()
	start := f.n.Load()
	deadline := time.Now().Add(within)
	for f.n.Load() < start+min {
		if err, _ := f.err.Load().(error); err != nil {
			t.Fatalf("in-flight stream broke: %v", err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("in-flight stream stalled at %d blocks (wanted %d more)", f.n.Load(), min)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (f *inflight) finish(t *testing.T) int64 {
	t.Helper()
	close(f.stop)
	f.wg.Wait()
	if err, _ := f.err.Load().(error); err != nil {
		t.Fatalf("in-flight stream broke: %v", err)
	}
	return f.n.Load()
}

func waitKind(t *testing.T, name string, s session.Session, want path.Kind, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for s.Path().Kind != want {
		if time.Now().After(deadline) {
			t.Fatalf("%s path is %v, want %v", name, s.Path().Kind, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// natsGrantEnv is a standard-scope grant that allows the NATS packet path.
func natsGrantEnv() *testkit.Env {
	return testkit.NewEnv([]string{"web", "telem"}, func(g *grant.Grant) { g.Paths.NATS = true })
}

// ICE dying mid-session must move the live QUIC connection to the NATS
// packet path without losing the in-flight stream, from either side.
func TestMidSessionFallbackToNATS(t *testing.T) {
	for _, killer := range []string{"client", "device"} {
		t.Run(killer, func(t *testing.T) {
			tcp, udp := tcpEcho(t), udpEcho(t)
			env := natsGrantEnv()
			cs, ds := signal.NewMemPair()
			var cice, dice *path.ICEPath
			cli, dev := connect(t, env, targetsFor(tcp, udp), cs, ds,
				client.Options{OnICE: func(p *path.ICEPath) { cice = p }},
				server.Options{OnICE: func(p *path.ICEPath) { dice = p }})
			if cli.err != nil || dev.err != nil {
				t.Fatalf("client=%v device=%v", cli.err, dev.err)
			}
			if cli.s.Path().Kind != path.Direct || dev.s.Path().Kind != path.Direct {
				t.Fatalf("started on %v / %v, want direct", cli.s.Path().Kind, dev.s.Path().Kind)
			}
			cev, dev2 := watch(cli.s), watch(dev.s)

			f := startInflight(t, cli.s, "web")
			f.progressed(t, 20, 5*time.Second)
			txDirect := cli.s.Stats().BytesTx[path.Direct]

			victim := cice
			if killer == "device" {
				victim = dice
			}
			killed := time.Now()
			if err := victim.Agent().Close(); err != nil {
				t.Fatal(err)
			}
			waitKind(t, "client", cli.s, path.NATS, 10*time.Second)
			waitKind(t, "device", dev.s, path.NATS, 10*time.Second)
			t.Logf("%s ICE killed; both sides on NATS after %v", killer, time.Since(killed).Round(time.Millisecond))

			// The same stream keeps working, and so do new ones and flows.
			f.progressed(t, 20, 10*time.Second)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			c, err := cli.s.OpenStream(ctx, "web")
			if err != nil {
				t.Fatalf("new stream after fallback: %v", err)
			}
			c.Write([]byte("nats"))
			b := make([]byte, 4)
			if _, err := io.ReadFull(c, b); err != nil || string(b) != "nats" {
				t.Fatalf("%q %v", b, err)
			}
			c.Close()
			fl, err := cli.s.OpenFlow(ctx, "telem")
			if err != nil {
				t.Fatal(err)
			}
			fl.Send([]byte("d"))
			if got, err := fl.Recv(ctx); err != nil || string(got) != "d" {
				t.Fatalf("%q %v", got, err)
			}
			blocks := f.finish(t)

			select {
			case <-cli.s.Done():
				t.Fatal("client session closed")
			case <-dev.s.Done():
				t.Fatal("device session closed")
			default:
			}
			for name, l := range map[string]*eventLog{"client": cev, "device": dev2} {
				e, ok := l.has(session.EventDegraded)
				if !ok {
					t.Errorf("%s: no Degraded event", name)
					continue
				}
				_ = e
			}
			st := cli.s.Stats()
			if st.BytesTx[path.NATS] == 0 || st.BytesRx[path.NATS] == 0 || st.BytesTx[path.Direct] < txDirect {
				t.Fatalf("meter did not split across paths: %+v", st)
			}
			t.Logf("%d blocks echoed in order across the switch; client bytes tx direct=%d nats=%d", blocks, st.BytesTx[path.Direct], st.BytesTx[path.NATS])
		})
	}
}

// Without paths.nats in the grant there is nothing to fall back to: a dead
// agent must not produce a NATS path (and the pkt frames are ignored).
func TestNoMidSessionFallbackWithoutGrantPath(t *testing.T) {
	tcp, udp := tcpEcho(t), udpEcho(t)
	env := testkit.NewEnv([]string{"web", "telem"}, nil)
	cs, ds := signal.NewMemPair()
	var cice *path.ICEPath
	cli, dev := connect(t, env, targetsFor(tcp, udp), cs, ds, client.Options{OnICE: func(p *path.ICEPath) { cice = p }}, server.Options{})
	if cli.err != nil || dev.err != nil {
		t.Fatalf("client=%v device=%v", cli.err, dev.err)
	}
	cice.Agent().Close()
	time.Sleep(1500 * time.Millisecond)
	if cli.s.Path().Kind == path.NATS || dev.s.Path().Kind == path.NATS {
		t.Fatal("fell back to NATS although the grant does not allow it")
	}
}

var candPort = regexp.MustCompile(`^\S+ \d+ udp \d+ (\S+) (\d+) typ host`)

func localAddrs(t *testing.T, p *path.ICEPath) map[string]bool {
	t.Helper()
	info, err := p.Local()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, c := range info.Candidates {
		// "candidate:<foundation> <comp> udp <prio> <ip> <port> typ host"
		c = regexp.MustCompile(`^(a=)?candidate:`).ReplaceAllString(c, "")
		if m := candPort.FindStringSubmatch(c); m != nil {
			out[m[1]+":"+m[2]] = true
		}
	}
	return out
}

// An ICE restart that gives the client new local candidates (new
// address:port tuples) keeps the QUIC connection and the stream in flight.
// On this single-interface loopback the "address change" is a new port per
// generation; test/netns changes the actual IP.
func TestICERestartWithChangedLocalAddress(t *testing.T) {
	tcp, udp := tcpEcho(t), udpEcho(t)
	env := testkit.NewEnv([]string{"web", "telem"}, nil)
	cs, ds := signal.NewMemPair()
	var cice *path.ICEPath
	cli, dev := connect(t, env, targetsFor(tcp, udp), cs, ds, client.Options{OnICE: func(p *path.ICEPath) { cice = p }}, server.Options{})
	if cli.err != nil || dev.err != nil {
		t.Fatalf("client=%v device=%v", cli.err, dev.err)
	}
	cev := watch(cli.s)
	f := startInflight(t, cli.s, "web")
	f.progressed(t, 20, 5*time.Second)

	for round := 1; round <= 2; round++ {
		if round > 1 {
			// The device rate-limits peer-initiated restarts (L3).
			time.Sleep(path.RemoteRestartInterval)
		}
		before := localAddrs(t, cice)
		if len(before) == 0 {
			t.Fatal("no local host candidates")
		}
		start := time.Now()
		if err := cice.Restart(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(15 * time.Second)
		var after map[string]bool
		for {
			after = localAddrs(t, cice)
			same := false
			for a := range after {
				if before[a] {
					same = true
				}
			}
			if len(after) > 0 && !same {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("round %d: local candidates did not change: %v -> %v", round, before, after)
			}
			time.Sleep(20 * time.Millisecond)
		}
		// Traffic must flow on the new tuple: wait for echoes that were
		// sent after the restart completed, then check health.
		f.progressed(t, 40, 20*time.Second)
		t.Logf("restart %d: %v -> %v, stream healthy %v after restart", round, before, after, time.Since(start).Round(time.Millisecond))
	}
	blocks := f.finish(t)
	if _, ok := cev.has(session.EventClosed); ok {
		t.Fatal("session closed during restart")
	}
	select {
	case <-cli.s.Done():
		t.Fatal("client session ended")
	case <-dev.s.Done():
		t.Fatal("device session ended")
	default:
	}
	if k := cli.s.Path().Kind; k != path.Direct {
		t.Fatalf("path after restarts: %v", k)
	}
	// A fresh stream and the control stream still work.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := cli.s.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d blocks echoed in order across 2 restarts", blocks)
}

// L4: a pkt frame injected on the signalling channel must not move a
// healthy direct session onto the NATS path.
func TestPktFrameIgnoredWhileICEHealthy(t *testing.T) {
	tcp, udp := tcpEcho(t), udpEcho(t)
	env := natsGrantEnv()
	cs, ds := signal.NewMemPair()
	var ignored atomic.Uint64
	cli, dev := connect(t, env, targetsFor(tcp, udp), cs, ds, client.Options{}, server.Options{PktIgnored: &ignored})
	if cli.err != nil || dev.err != nil {
		t.Fatalf("client=%v device=%v", cli.err, dev.err)
	}
	if dev.s.Path().Kind != path.Direct {
		t.Fatalf("device on %v", dev.s.Path().Kind)
	}
	for i := 0; i < 5; i++ {
		if err := cs.Send(context.Background(), signal.Frame{T: signal.TPkt, Pkt: []byte("forged")}); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for ignored.Load() < 5 {
		if time.Now().After(deadline) {
			t.Fatalf("pkt frames ignored = %d, want 5", ignored.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if k := dev.s.Path().Kind; k != path.Direct {
		t.Fatalf("device switched to %v on a forged pkt frame", k)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := cli.s.Ping(ctx); err != nil {
		t.Fatal(err)
	}
}
