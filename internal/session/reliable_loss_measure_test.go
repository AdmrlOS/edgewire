package session

import (
	"context"
	"fmt"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestReliableEighteenPercentMeasurements(t *testing.T) {
	if os.Getenv("EW_MEASURE_RELIABLE") == "" {
		t.Skip("EW_MEASURE_RELIABLE=1")
	}
	for _, rtt := range []time.Duration{150, 600} {
		t.Run(fmt.Sprintf("rtt%d", rtt), func(t *testing.T) {
			e := testkit.NewNetChangeDelay(t, rtt*time.Millisecond/2)
			p := mustPair(t, pairOpts{paths: func(tb testing.TB) (path.PathConn, path.PathConn) {
				a, err := e.Cli.ListenPacket("udp4", "10.0.0.2:30000")
				if err != nil {
					t.Fatal(err)
				}
				b, err := e.Dev.ListenPacket("udp4", "10.0.0.9:30000")
				if err != nil {
					t.Fatal(err)
				}
				return &measurePath{PacketConn: a, remote: b.LocalAddr(), events: make(chan path.Event)}, &measurePath{PacketConn: b, remote: a.LocalAddr(), events: make(chan path.Event)}
			}})
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			var received atomic.Int64
			go func() {
				s, _, err := p.dev.AcceptStream(ctx)
				if err != nil {
					return
				}
				b := make([]byte, 32768)
				for {
					n, err := s.Read(b)
					received.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
			s, err := p.cli.OpenStream(ctx, "echo")
			if err != nil {
				t.Fatal(err)
			}
			model, _ := testkit.NewLossModel(.18, 1, 42)
			e.SetLossModel(model)
			start := time.Now()
			done := make(chan struct{})
			go func() { defer close(done); _, _ = io.CopyN(s, zeroReader{}, 16<<20) }()
			time.Sleep(5 * time.Second)
			n := received.Load()
			s.Close()
			t.Logf("RELIABLE rtt_ms=%d bytes=%d seconds=%.3f goodput_bps=%.0f", rtt, n, time.Since(start).Seconds(), float64(n)*8/time.Since(start).Seconds())
		})
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }
