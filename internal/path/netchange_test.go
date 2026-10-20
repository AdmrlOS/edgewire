package path_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

// lossySig wraps a signaler so a test can cut it (frames vanish) and restore it.
type lossySig struct {
	signal.Signaler
	down atomic.Bool
	sent atomic.Int32
	hold atomic.Bool
	mu   sync.Mutex
	out  []signal.Frame // every frame the path tried to send, in order
	held []signal.Frame
}

// release flushes the frames held while hold was set, in order.
func (l *lossySig) release() {
	l.hold.Store(false)
	l.mu.Lock()
	h := l.held
	l.held = nil
	l.mu.Unlock()
	for _, f := range h {
		_ = l.Signaler.Send(context.Background(), f)
	}
}

// restartsSent returns the restart frames sent for generation g.
func (l *lossySig) restartsSent(g uint32) []signal.Frame {
	l.mu.Lock()
	defer l.mu.Unlock()
	var r []signal.Frame
	for _, f := range l.out {
		if f.T == signal.TRestart && f.G == g {
			r = append(r, f)
		}
	}
	return r
}

func (l *lossySig) Send(ctx context.Context, f signal.Frame) error {
	l.sent.Add(1)
	l.mu.Lock()
	l.out = append(l.out, f)
	if l.hold.Load() {
		l.held = append(l.held, f)
		l.mu.Unlock()
		return nil
	}
	l.mu.Unlock()
	if l.down.Load() {
		return nil
	}
	return l.Signaler.Send(ctx, f)
}

// connectedPair brings up a controlling client and a device over env.
func connectedPair(t *testing.T, e *testkit.NetChange, cfg path.ICEConfig) (cli, dev *path.ICEPath, csig, dsig *lossySig) {
	t.Helper()
	cs, ds0 := signal.NewMemPair()
	csig, dsig = &lossySig{Signaler: cs}, &lossySig{Signaler: ds0}
	ds := dsig
	var err error
	dev, err = path.NewICE(path.ICEConfig{Net: e.Dev, AllowPrivatePeers: true})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Net == nil {
		cfg.Net = e.Cli
	}
	cfg.Controlling, cfg.AllowPrivatePeers = true, true
	cli, err = path.NewICE(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close(); dev.Close() })
	ctx := context.Background()
	dev.WaitGathered(ctx, path.GatherWait)
	if err := dev.Start(ctx, ds, nil); err != nil {
		t.Fatal(err)
	}
	info, _ := dev.Local()
	if err := cli.Start(ctx, csig, &info); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*path.ICEPath{cli, dev} {
		if err := p.Wait(ctx, 10*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	return cli, dev, csig, dsig
}

// The client's network changes mid-session: its old address stops working and
// a new one appears. ICE must come back on the new address by itself, well
// inside the QUIC idle timeout that bounds the session's life.
func TestICERecoversAfterClientAddressChange(t *testing.T) {
	e := testkit.NewNetChange(t)
	cli, _, _, _ := connectedPair(t, e, path.ICEConfig{})
	for i := 0; cli.Path().Local == ""; i++ {
		if i > 200 {
			t.Fatal("no selected pair")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := cli.Path().Local; got[:8] != e.OldIP {
		t.Fatalf("initial local %q", got)
	}
	start := time.Now()
	e.Move()
	deadline := time.Now().Add(12 * time.Second)
	for {
		if i := cli.Path(); cli.Connected() && i.Local != "" && i.Local[:8] == "10.0.0.3" {
			t.Logf("recovered on %s -> %s after %v", i.Local, i.Remote, time.Since(start).Round(100*time.Millisecond))
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no recovery after %v: connected=%v path=%+v", time.Since(start).Round(time.Second), cli.Connected(), cli.Path())
		}
		time.Sleep(50 * time.Millisecond)
	}
}
