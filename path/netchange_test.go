package path_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/path"
	"github.com/AdmrlOS/edgewire/signal"
)

// lossySig wraps a signaler so a test can cut it (frames vanish) and restore it.
type lossySig struct {
	signal.Signaler
	down atomic.Bool
	sent atomic.Int32
}

func (l *lossySig) Send(ctx context.Context, f signal.Frame) error {
	l.sent.Add(1)
	if l.down.Load() {
		return nil
	}
	return l.Signaler.Send(ctx, f)
}

// connectedPair brings up a controlling client and a device over env.
func connectedPair(t *testing.T, e *testkit.NetChange, cfg path.ICEConfig) (cli, dev *path.ICEPath, csig *lossySig) {
	t.Helper()
	cs, ds := signal.NewMemPair()
	csig = &lossySig{Signaler: cs}
	var err error
	dev, err = path.NewICE(path.ICEConfig{Net: e.Dev, AllowPrivatePeers: true})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Net, cfg.Controlling, cfg.AllowPrivatePeers = e.Cli, true, true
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
	return cli, dev, csig
}

// The client's network changes mid-session: its old address stops working and
// a new one appears. ICE must come back on the new address by itself, well
// inside the QUIC idle timeout that bounds the session's life.
func TestICERecoversAfterClientAddressChange(t *testing.T) {
	e := testkit.NewNetChange(t)
	cli, _, _ := connectedPair(t, e, path.ICEConfig{AutoRestart: true})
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
