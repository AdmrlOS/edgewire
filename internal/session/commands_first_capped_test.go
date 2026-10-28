package session

import (
	"context"
	"encoding/binary"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

func TestCommandsFirstCappedLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := mustPair(t, pairOpts{paths: func(tb testing.TB) (path.PathConn, path.PathConn) {
			a, b := testkit.MemPair(tb)
			return &cappedLink{PathConn: a, rate: 2_500_000, delay: 100 * time.Millisecond, queue: 100 * time.Millisecond}, &cappedLink{PathConn: b, rate: 2_500_000, delay: 100 * time.Millisecond, queue: 100 * time.Millisecond}
		}})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var bytes, received, late atomic.Int64
		go func() {
			s, _, err := p.dev.AcceptStream(ctx)
			if err != nil {
				return
			}
			defer s.Close()
			buf := make([]byte, 65536)
			for {
				n, err := s.Read(buf)
				bytes.Add(int64(n))
				if err != nil {
					return
				}
			}
		}()
		go func() {
			s, err := p.cli.OpenStream(ctx, "echo")
			if err != nil {
				return
			}
			defer s.Close()
			_, _ = io.Copy(s, zeroReader{})
		}()
		accepted := make(chan Flow, 1)
		go func() {
			r, err := p.dev.AcceptFlow(ctx)
			if err != nil {
				return
			}
			f, err := r.Accept()
			if err == nil {
				accepted <- f
			}
		}()
		f, err := p.cli.OpenFlow(ctx, "udp", WithDeadline(150*time.Millisecond, "datagram", 4096))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		g := <-accepted
		defer g.Close()
		go func() {
			for {
				b, err := g.Recv(ctx)
				if err != nil {
					return
				}
				if time.Since(time.Unix(0, int64(binary.BigEndian.Uint64(b)))) > 260*time.Millisecond {
					t.Logf("late at %v delay %v", time.Now(), time.Since(time.Unix(0, int64(binary.BigEndian.Uint64(b)))))
					late.Add(1)
				}
				received.Add(1)
			}
		}()
		stop := make(chan struct{})
		go func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				b := make([]byte, 64)
				binary.BigEndian.PutUint64(b, uint64(time.Now().UnixNano()))
				_ = f.Send(b)
				time.Sleep(20 * time.Millisecond)
			}
		}()
		time.Sleep(15 * time.Second)
		start := bytes.Load()
		time.Sleep(15 * time.Second)
		got := float64(bytes.Load()-start) / 15
		t.Logf("bulk %.3f Mbit/s commands received=%d late=%d", got*8/1e6, received.Load(), late.Load())
		close(stop)
		cancel()
		f.Close()
		g.Close()
		p.cli.Close(OK, "")
		p.dev.Close(OK, "")
		time.Sleep(time.Second)
		if got < .75*(2_500_000-7200)*.9 {
			t.Errorf("bulk %.0f below 90%% of share-adjusted capacity", got)
		}
		if late.Load() != 0 {
			t.Errorf("late commands %d", late.Load())
		}
	})
}
