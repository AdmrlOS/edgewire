package session

import (
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

// cappedLink is a one-direction bounded serialization FIFO (rate bytes/s,
// buffer of queue time) followed by fixed propagation delay, on virtual time.
type cappedLink struct {
	path.PathConn
	rate  int64
	delay time.Duration
	queue time.Duration
	mu    sync.Mutex
	next  time.Time
	drops atomic.Int64
	done  atomic.Bool
}

func (l *cappedLink) WriteTo(p []byte, a net.Addr) (int, error) {
	l.mu.Lock()
	now := time.Now()
	due := l.next
	if due.Before(now) {
		due = now
	}
	due = due.Add(time.Duration(len(p)) * time.Second / time.Duration(l.rate))
	if due.Sub(now) > l.queue {
		l.mu.Unlock()
		l.drops.Add(1)
		return len(p), nil
	}
	l.next = due
	l.mu.Unlock()
	b := append([]byte(nil), p...)
	time.AfterFunc(due.Add(l.delay).Sub(now), func() {
		if !l.done.Load() {
			_, _ = l.PathConn.WriteTo(b, a)
		}
	})
	return len(p), nil
}

func (l *cappedLink) Close() error { l.done.Store(true); return l.PathConn.Close() }

// runCappedBulk returns the goodput (bytes/s) of one Reliable stream from the
// client to the device over a symmetric capped link, measured after warmup.
func runCappedBulk(t *testing.T, cc string, mbit int, rtt, queue, warm, measure time.Duration) (float64, *cappedLink, error) {
	rate := int64(mbit) * 125000
	var cl *cappedLink
	p := mustPair(t, pairOpts{
		cliMod: func(c *Config) { c.CongestionControl = cc },
		devMod: func(c *Config) { c.CongestionControl = cc },
		paths: func(tb testing.TB) (path.PathConn, path.PathConn) {
			a, b := testkit.MemPair(tb)
			cl = &cappedLink{PathConn: a, rate: rate, delay: rtt / 2, queue: queue}
			return cl, &cappedLink{PathConn: b, rate: rate, delay: rtt / 2, queue: queue}
		}})
	done := make(chan struct{})
	n := new(atomic.Int64)
	var rerr atomic.Value
	go func() {
		s, _, err := p.dev.AcceptStream(p.cli.q.Context())
		if err != nil {
			return
		}
		buf := make([]byte, 65536)
		for {
			k, e := s.Read(buf)
			n.Add(int64(k))
			if e != nil && e != io.EOF {
				rerr.Store(e)
			}
			if e != nil {
				return
			}
		}
	}()
	go func() {
		s, err := p.cli.OpenStream(p.cli.q.Context(), "echo")
		if err != nil {
			return
		}
		_ = s.SetWriteDeadline(time.Now().Add(warm + measure))
		buf := make([]byte, 32768)
		for {
			if _, err := s.Write(buf); err != nil {
				return
			}
		}
	}()
	if os.Getenv("EW_TRACE") != "" {
		var last int64
		go func() {
			for i := 0; ; i++ {
				time.Sleep(time.Second)
				select {
				case <-done:
					return
				default:
				}
				bw, _, _ := p.cli.cfg.estimate.Capacity()
				st := p.cli.q.ConnectionStats()
				t.Logf("t=%2ds recv=%.1fMB drops=%d bw=%.1fMbit pace=%.1fMbit lost=%d srtt=%v", i+1, float64(n.Load())/1e6, cl.drops.Load()-last, float64(bw)*8/1e6, float64(p.cli.cfg.estimate.PacingRate())*8/1e6, st.PacketsLost, st.SmoothedRTT)
				last = cl.drops.Load()
			}
		}()
	}
	time.Sleep(warm)
	start := n.Load()
	if cc == "bbr" && mbit == 100 {
		// Uniform virtual-time samples measure configured pacing (not packet
		// spacing), and RTT above the independently measured propagation floor.
		var ratios float64
		var queues []time.Duration
		for elapsed := time.Duration(0); elapsed < measure; elapsed += 10 * time.Millisecond {
			time.Sleep(10 * time.Millisecond)
			bw, base, _ := p.cli.cfg.estimate.Capacity()
			if bw > 0 {
				ratios += float64(p.cli.cfg.estimate.PacingRate()) / float64(bw)
				queues = append(queues, max(0, p.cli.q.ConnectionStats().SmoothedRTT-base))
			}
		}
		slices.Sort(queues)
		if len(queues) == 0 {
			t.Fatal("no steady-state controller samples")
		}
		ratio := ratios / float64(len(queues))
		median := queues[len(queues)/2]
		t.Logf("steady pacing/BtlBw=%.4f queue p50=%v", ratio, median)
		if ratio > 1.05 {
			t.Errorf("steady pacing/BtlBw %.4f > 1.05", ratio)
		}
		if median > 25*time.Millisecond {
			t.Errorf("standing queue p50 %v > 25ms", median)
		}
	} else {
		time.Sleep(measure)
	}
	got := float64(n.Load()-start) / measure.Seconds()
	var err error
	if v := rerr.Load(); v != nil {
		err = v.(error)
	}
	close(done)
	p.cli.Close(OK, "")
	p.dev.Close(OK, "")
	time.Sleep(time.Second)
	return got, cl, err
}

// A single Reliable stream must fill a capped long-fat link. With the default
// BBR the sender's own admission gate paced writes at the measured delivery
// rate, so BBR only saw application-limited samples and never probed upward.
func TestBBRReliableFillsCappedLink(t *testing.T) {
	const mbit = 20
	for _, cc := range []string{"bbr", "cubic"} {
		t.Run(cc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				got, cl, err := runCappedBulk(t, cc, mbit, 200*time.Millisecond, 200*time.Millisecond, 15*time.Second, 15*time.Second)
				if err != nil {
					t.Fatalf("stream error: %v", err)
				}
				want := 0.85 * float64(mbit) * 125000 * 1200 / 1252
				t.Logf("%s: %.2f Mbit/s of %d (drops %d)", cc, got*8/1e6, mbit, cl.drops.Load())
				if got < want {
					t.Fatalf("%s goodput %.2f Mbit/s < %.2f Mbit/s (85%% of cap)", cc, got*8/1e6, want*8/1e6)
				}
			})
		})
	}
}

// The 100 Mbit/s, 230 ms, 100 ms-queue shape of the P0 downlink: BBR startup
// overshoot tail-drops interleaved packets and must neither kill the stream
// (frame sorter gap limit) nor leave the link idle.
func TestBBRReliableDeepBDP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		got, cl, err := runCappedBulk(t, "bbr", 100, 230*time.Millisecond, 100*time.Millisecond, 10*time.Second, 30*time.Second)
		t.Logf("bbr 100 Mbit/s: %.2f Mbit/s (drops %d) err=%v", got*8/1e6, cl.drops.Load(), err)
		if err != nil {
			t.Fatalf("stream error: %v", err)
		}
		if got*8/1e6 < 90 {
			t.Fatalf("goodput %.2f Mbit/s < 90", got*8/1e6)
		}
	})
}
