package session

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
)

// ratePair is a client/device pair over real loopback UDP with the client's
// egress limited to mbps, so the path rather than the CPU is the bottleneck.
func ratePair(t *testing.T, mbps int) *pair {
	return mustPair(t, pairOpts{
		paths: func(t testing.TB) (path.PathConn, path.PathConn) {
			c, d := udpPair(t)
			return path.NewRate(c, mbps), d
		},
	})
}

// sinkServer counts bytes received per target.
func sinkServer(c *Conn) map[string]*atomic.Uint64 {
	counts := map[string]*atomic.Uint64{"echo": {}, "tcp2": {}}
	go func() {
		for {
			s, target, err := c.AcceptStream(context.Background())
			if err != nil {
				return
			}
			n := counts[target]
			go func() {
				buf := make([]byte, 64<<10)
				for {
					k, err := s.Read(buf)
					n.Add(uint64(k))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return counts
}

// saturate writes to c until stop is closed.
func saturate(wg *sync.WaitGroup, c io.Writer, stop <-chan struct{}) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 16<<10)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := c.Write(buf); err != nil {
				return
			}
		}
	}()
}

// ratio runs two saturating streams and returns bytes(a)/bytes(b) as the
// device received them, measured over a window that excludes ramp-up.
func ratio(t *testing.T, pa, pb Priority) float64 {
	p := ratePair(t, 40)
	counts := sinkServer(p.dev)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, err := p.cli.OpenStream(ctx, "echo", WithPriority(pa))
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.cli.OpenStream(ctx, "tcp2", WithPriority(pb))
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	saturate(&wg, a, stop)
	saturate(&wg, b, stop)
	time.Sleep(1500 * time.Millisecond)
	a0, b0 := counts["echo"].Load(), counts["tcp2"].Load()
	time.Sleep(4 * time.Second)
	a1, b1 := counts["echo"].Load(), counts["tcp2"].Load()
	close(stop)
	a.Close()
	b.Close()
	wg.Wait()
	da, db := float64(a1-a0), float64(b1-b0)
	if db == 0 {
		t.Fatalf("lower priority stream starved: %v vs %v bytes", da, db)
	}
	t.Logf("%v vs %v: %.0f KiB vs %.0f KiB in 4 s (%.1f Mbit/s total) ratio %.2f", pa, pb, da/1024, db/1024, (da+db)*8/4/1e6, da/db)
	if (da+db)*8/4/1e6 > 55 {
		t.Logf("warning: measured rate exceeds the 40 Mbit/s cap; path is not the bottleneck")
	}
	return da / db
}

func TestPriorityByteRatio(t *testing.T) {
	cases := []struct {
		a, b Priority
		want float64
	}{
		{High, Normal, 4},
		{Normal, Low, 4},
		{Critical, High, 4},
	}
	for _, c := range cases {
		got := ratio(t, c.a, c.b)
		if got < c.want*0.75 || got > c.want*1.3 {
			t.Errorf("%v vs %v: byte ratio %.2f, want %.1f +30%%/-25%%", c.a, c.b, got, c.want)
		}
	}
}

func TestEqualPriorityIsFair(t *testing.T) {
	got := ratio(t, Normal, Normal)
	if got < 0.75 || got > 1.3 {
		t.Errorf("equal priorities: ratio %.2f", got)
	}
}

func TestSingleStreamNeverContends(t *testing.T) {
	p := mustPair(t, pairOpts{})
	counts := sinkServer(p.dev)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s, err := p.cli.OpenStream(ctx, "echo", WithPriority(High))
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256<<10)
	for i := 0; i < 40; i++ {
		if _, err := s.Write(buf); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	if _, err := p.cli.Ping(ctx); err != nil { // control traffic alongside is fine
		t.Fatal(err)
	}
	st := p.cli.Stats()
	if st.SchedContended != 0 {
		t.Fatalf("scheduler took the slow path %d times with one data stream", st.SchedContended)
	}
	if st.PriorityBytes[High] != 40*256<<10 {
		t.Fatalf("priority bytes %v", st.PriorityBytes)
	}
	_ = counts
}

func TestControlStreamStaysResponsiveUnderLoad(t *testing.T) {
	p := ratePair(t, 20)
	sinkServer(p.dev)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for _, tgt := range []string{"echo", "tcp2"} {
		s, err := p.cli.OpenStream(ctx, tgt, WithPriority(High))
		if err != nil {
			t.Fatal(err)
		}
		saturate(&wg, s, stop)
	}
	time.Sleep(500 * time.Millisecond)
	var worst time.Duration
	for i := 0; i < 5; i++ {
		d, err := p.cli.Ping(ctx)
		if err != nil {
			t.Fatal(err)
		}
		worst = max(worst, d)
	}
	close(stop)
	wg.Wait()
	t.Logf("worst ping with two saturating High streams at 20 Mbit/s: %v", worst)
	if worst > 2*time.Second {
		t.Fatalf("ping took %v", worst)
	}
	if p.cli.Stats().PriorityBytes[Critical] == 0 {
		t.Fatal("control stream bytes not accounted as Critical")
	}
}

func TestInvalidPriority(t *testing.T) {
	p := mustPair(t, pairOpts{})
	if _, err := p.cli.OpenStream(context.Background(), "echo", WithPriority(9)); err == nil {
		t.Fatal("invalid priority accepted")
	}
	if _, err := p.cli.OpenFlow(context.Background(), "udp", WithPriority(9)); err == nil {
		t.Fatal("invalid priority accepted on flow")
	}
	if Priority(9).Weight() != 4 || High.String() != "high" || Priority(7).String() == "" {
		t.Fatal("priority helpers")
	}
	for p := Low; p <= Critical; p++ {
		if fromWirePrio(wirePrio(p)) != p {
			t.Fatalf("wire priority round trip for %v", p)
		}
	}
}

func TestPriorityReachesDevice(t *testing.T) {
	p := mustPair(t, pairOpts{})
	got := make(chan Priority, 1)
	go func() {
		c, _, err := p.dev.AcceptStream(context.Background())
		if err == nil {
			c.Write([]byte("x")) // acks
			got <- c.(*Stream).Priority()
		}
	}()
	if _, err := p.cli.OpenStream(context.Background(), "echo", WithPriority(Low)); err != nil {
		t.Fatal(err)
	}
	if pr := <-got; pr != Low {
		t.Fatalf("device stream priority %v", pr)
	}
}

// A write blocked on budget must honour its deadline and stream close.
func TestScheduledWriteDeadlineAndClose(t *testing.T) {
	sc := newSched(make(chan struct{}))
	hog := &schedEntry{w: Critical.Weight()}
	e := &schedEntry{w: Low.Weight()}
	hogT := sc.begin(hog)
	defer hogT.end()
	// hog keeps credit and keeps "writing", so the Low entry, once it has
	// used its small share, has to wait for a round that never comes.
	if _, err := sc.acquire(&hogT, 1, nil, time.Time{}, 0); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	_, err := sc.write(e, Low, make([]byte, 100000), func(b []byte) (int, error) { return len(b), nil }, done,
		func() time.Time { return time.Now().Add(50 * time.Millisecond) })
	if err == nil || !isTimeout(err) {
		t.Fatalf("want deadline error, got %v", err)
	}
	go func() { time.Sleep(30 * time.Millisecond); close(done) }()
	if _, err := sc.write(e, Low, make([]byte, 100000), func(b []byte) (int, error) { return len(b), nil }, done,
		func() time.Time { return time.Time{} }); err == nil {
		t.Fatal("write on closed stream succeeded")
	}
}

func isTimeout(err error) bool { return errors.Is(err, os.ErrDeadlineExceeded) }

func TestFlowPriorityBudgetDropsRatherThanBlocks(t *testing.T) {
	sc := newSched(make(chan struct{}))
	hog := &schedEntry{w: Critical.Weight()}
	hogT := sc.begin(hog)
	defer hogT.end()
	if _, err := sc.acquire(&hogT, 1, nil, time.Time{}, 0); err != nil {
		t.Fatal(err)
	}
	e := &schedEntry{w: Low.Weight()}
	start := time.Now()
	tk, ok := sc.admitDatagram(e, Low, 5000, nil)
	tk.end()
	if ok {
		t.Fatal("datagram admitted without budget")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("datagram waited %v", d)
	}
	if sc.dgDropped.Load() != 1 {
		t.Fatal("drop not counted")
	}
}

// BenchmarkSchedFastPath is the cost the scheduler adds to a write when a
// single stream is writing: two atomic adds and two loads.
func BenchmarkSchedFastPath(b *testing.B) {
	sc := newSched(make(chan struct{}))
	e := &schedEntry{w: 4}
	buf := make([]byte, 16<<10)
	w := func(p []byte) (int, error) { return len(p), nil }
	dl := func() time.Time { return time.Time{} }
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sc.write(e, Normal, buf, w, nil, dl)
	}
}

// BenchmarkStreamThroughput compares a scheduled Write with a bypassing
// qs.Write on one stream over loopback.
func BenchmarkStreamThroughput(b *testing.B) {
	for _, mode := range []string{"direct", "scheduled"} {
		b.Run(mode, func(b *testing.B) {
			p := mustPair(b, pairOpts{paths: func(t testing.TB) (path.PathConn, path.PathConn) {
				c, d := udpPair(t)
				return c, d
			}})
			sinkServer(p.dev)
			s, err := p.cli.OpenStream(context.Background(), "echo")
			if err != nil {
				b.Fatal(err)
			}
			st := s.(*Stream)
			buf := make([]byte, 64<<10)
			b.SetBytes(int64(len(buf)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var err error
				if mode == "direct" {
					_, err = st.qs.Write(buf)
				} else {
					_, err = st.Write(buf)
				}
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestFlowPriorityRatio(t *testing.T) {
	p := ratePair(t, 20)
	var mu sync.Mutex
	rx := map[uint64]int{}
	go func() {
		for {
			req, err := p.dev.AcceptFlow(context.Background())
			if err != nil {
				return
			}
			f, err := req.Accept()
			if err != nil {
				return
			}
			go func() {
				for {
					if _, err := f.Recv(context.Background()); err != nil {
						return
					}
					mu.Lock()
					rx[f.ID()]++
					mu.Unlock()
				}
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	hi, err := p.cli.OpenFlow(ctx, "udp", WithPriority(High))
	if err != nil {
		t.Fatal(err)
	}
	lo, err := p.cli.OpenFlow(ctx, "udp", WithPriority(Normal))
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	sendErrors := make(chan error, 2)
	var wg sync.WaitGroup
	for _, f := range []Flow{hi, lo} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 1000)
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := f.Send(buf); err != nil {
					sendErrors <- err
					return
				}
			}
		}()
	}
	defer func() { close(stop); wg.Wait() }()
	// Measure enough admitted bytes to amortize the initial unopposed round
	// and final in-flight datagrams. Wall-clock time bounds failure, not the
	// sample: a busy race runner must still exercise the same number of rounds.
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for p.cli.Stats().PriorityBytes[Normal] < 2<<20 {
		select {
		case <-tick.C:
		case err := <-sendErrors:
			t.Fatal("flow Send failed:", err)
		case <-ctx.Done():
			t.Fatal("flows made insufficient admission progress:", ctx.Err())
		}
	}
	st := p.cli.Stats()
	r := float64(st.PriorityBytes[High]) / float64(st.PriorityBytes[Normal])
	mu.Lock()
	h, l := rx[hi.ID()], rx[lo.ID()]
	mu.Unlock()
	t.Logf("sender admitted High %d, Normal %d bytes, ratio %.2f; received %d/%d datagrams; budget drops %d",
		st.PriorityBytes[High], st.PriorityBytes[Normal], r, h, l, st.DatagramsDropped)
	// Priority promises weighted sender admission, not reliable delivery or
	// weighted receiver queues. The latter can independently drop datagrams.
	// Use the SAME tight bounds as streams, rather than widening a lossy
	// receiver ratio until it passes. Exact round shares are checked separately.
	if r < 3 || r > 5.2 {
		t.Fatalf("sender flow admission ratio %.2f, want 4 +30%%/-25%%", r)
	}
	if h == 0 || l == 0 {
		t.Fatalf("both flows must deliver: High %d Normal %d", h, l)
	}
}

// L11: a peer cannot claim Critical for the replies we schedule.
func TestPeerChosenPriorityIsClampedToHigh(t *testing.T) {
	for _, tc := range []struct {
		wire uint8
		want Priority
	}{{0, Normal}, {wirePrio(Low), Low}, {wirePrio(High), High}, {wirePrio(Critical), High}, {200, Normal}} {
		if got := peerPrio(tc.wire); got != tc.want {
			t.Errorf("peerPrio(%d) = %v, want %v", tc.wire, got, tc.want)
		}
	}
	p := mustPair(t, pairOpts{})
	got := make(chan Priority, 2)
	go func() {
		c, _, err := p.dev.AcceptStream(context.Background())
		if err == nil {
			c.Write([]byte("x"))
			got <- c.(*Stream).Priority()
		}
	}()
	go func() {
		r, err := p.dev.AcceptFlow(context.Background())
		if err == nil {
			got <- r.prio
			r.Accept()
		}
	}()
	if _, err := p.cli.OpenStream(context.Background(), "echo", WithPriority(Critical)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.cli.OpenFlow(context.Background(), "udp", WithPriority(Critical)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		select {
		case pr := <-got:
			if pr != High {
				t.Fatalf("device applies %v for a peer that asked for Critical", pr)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("device never saw the open")
		}
	}
}
