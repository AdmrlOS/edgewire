package session

import (
	"io"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

// Both controllers must sustain the asymmetric pipe without starving the
// downlink of ACK credit. FIFO residence excludes propagation and host timing.
func TestBBRLatencyAsymmetricBulk(t *testing.T) {
	if os.Getenv("EW_ASYMMETRIC_GATE") != "1" {
		t.Skip("known failing asymmetric acceptance gate; set EW_ASYMMETRIC_GATE=1")
	}
	t.Setenv("EW_FACTOR_MODE", "on")
	synctest.Test(t, func(t *testing.T) {
		var up *cappedLink
		p := mustPair(t, pairOpts{
			cliMod: func(c *Config) { c.CongestionControl = "bbr" },
			devMod: func(c *Config) { c.CongestionControl = "bbr" },
			paths: func(tb testing.TB) (path.PathConn, path.PathConn) {
				a, b := testkit.MemPair(tb)
				up = &cappedLink{PathConn: b, rate: 15 * 125000, delay: 115 * time.Millisecond, queue: 100 * time.Millisecond}
				return &cappedLink{PathConn: a, rate: 100 * 125000, delay: 115 * time.Millisecond, queue: 100 * time.Millisecond}, up
			},
		})
		var downBytes, upBytes atomic.Int64
		start := func(sender, receiver *Conn, count *atomic.Int64) {
			go func() {
				s, _, err := receiver.AcceptStream(receiver.q.Context())
				if err != nil {
					return
				}
				defer s.Close()
				if err := s.(interface{ Ack() error }).Ack(); err != nil {
					return
				}
				go func() {
					b := make([]byte, 65536)
					for {
						if _, err := s.Write(b); err != nil {
							return
						}
					}
				}()
				b := make([]byte, 65536)
				for {
					n, err := s.Read(b)
					count.Add(int64(n))
					if err != nil {
						if err != io.EOF && receiver.q.Context().Err() == nil {
							t.Log(err)
						}
						return
					}
				}
			}()
			go func() {
				s, err := sender.OpenStream(sender.q.Context(), "echo")
				if err != nil {
					return
				}
				defer s.Close()
				go func() {
					b := make([]byte, 65536)
					for {
						n, err := s.Read(b)
						upBytes.Add(int64(n))
						if err != nil {
							return
						}
					}
				}()
				b := make([]byte, 65536)
				for {
					if _, err := s.Write(b); err != nil {
						return
					}
				}
			}()
		}
		start(p.cli, p.dev, &downBytes)
		time.Sleep(15 * time.Second)
		d0, u0 := downBytes.Load(), upBytes.Load()
		var queues []time.Duration
		for range 3000 {
			time.Sleep(10 * time.Millisecond)
			up.mu.Lock()
			queues = append(queues, max(0, up.next.Sub(time.Now())))
			up.mu.Unlock()
		}
		d, u := float64(downBytes.Load()-d0)*8/30e6, float64(upBytes.Load()-u0)*8/30e6
		slices.Sort(queues)
		q99 := queues[len(queues)*99/100]
		t.Logf("down=%.3f up=%.3f Mbit/s uplink FIFO p99=%v", d, u, q99)
		if d < 80 {
			t.Errorf("downlink %.3f < 80 Mbit/s", d)
		}
		if u < 12 {
			t.Errorf("uplink %.3f < 12 Mbit/s", u)
		}
		if q99 > 30*time.Millisecond {
			t.Errorf("uplink queue p99 %v > q20ms + 10ms", q99)
		}
		p.cli.Close(OK, "")
		p.dev.Close(OK, "")
		time.Sleep(time.Second)
	})
}
