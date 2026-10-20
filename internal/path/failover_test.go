package path_test

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	grant "github.com/AdmrlOS/edgewire/internal/transportcfg"
	"github.com/pion/transport/v5"
)

// addNet is a host network with an extra address that can appear: an address
// that is merely added must never fire trigger T1.
type addNet struct {
	transport.Net
	extra atomic.Bool
}

func (a *addNet) Interfaces() ([]*transport.Interface, error) {
	ifs, err := a.Net.Interfaces()
	if err != nil || !a.extra.Load() {
		return ifs, err
	}
	x := transport.NewInterface(net.Interface{Index: 99, Name: "eth9", Flags: net.FlagUp})
	x.AddAddress(&net.IPNet{IP: net.ParseIP("10.0.0.77"), Mask: net.CIDRMask(24, 32)})
	return append(ifs, x), nil
}

func fast() path.ICEConfig { return path.ICEConfig{Liveness: grant.LivenessFast} }

// waitRestarts returns how long after t0 the path's restart count reached n.
func waitRestarts(t *testing.T, p *path.ICEPath, n int, t0 time.Time, limit time.Duration) time.Duration {
	t.Helper()
	for p.Restarts() < n {
		if time.Since(t0) > limit {
			t.Fatalf("restart %d did not happen within %v", n, limit)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return time.Since(t0)
}

func awaitPathGen(t *testing.T, p *path.ICEPath, gen uint32, limit time.Duration) {
	t.Helper()
	dl := time.After(limit)
	for {
		select {
		case e := <-p.Events():
			if e.Type == path.EventPathChanged && e.Generation >= gen {
				return
			}
		case <-dl:
			t.Fatalf("no path for generation %d within %v (connected=%v)", gen, limit, p.Connected())
		}
	}
}

// T1: the selected pair's local address vanishes: restart within the poll
// interval plus the coalescing delay, the signalling hook runs.
func TestT1FiresWhenSelectedAddressVanishes(t *testing.T) {
	e := testkit.NewNetChange(t)
	var hook atomic.Int32
	cfg := fast()
	cfg.OnNetChange = func() { hook.Add(1) }
	cli, _, _, _ := connectedPair(t, e, cfg)
	waitFor(t, "selected pair", func() bool { return cli.Path().Local != "" })
	t0 := time.Now()
	e.Move()
	d := waitRestarts(t, cli, 1, t0, 2*time.Second)
	if d > 500*time.Millisecond { // 250 ms poll + 100 ms coalescing + slack
		t.Fatalf("T1 restart after %v", d)
	}
	waitFor(t, "signalling hook", func() bool { return hook.Load() == 1 })
}

// T1 never fires for an added address, or for a notification without a change.
func TestT1AdditionsAndSpuriousEventsNeverFire(t *testing.T) {
	e := testkit.NewNetChange(t)
	an := &addNet{Net: e.Cli}
	var hook atomic.Int32
	cfg := fast()
	cfg.Net, cfg.OnNetChange = an, func() { hook.Add(1) }
	cli, dev, _, _ := connectedPair(t, e, cfg)
	waitFor(t, "selected pair", func() bool { return cli.Path().Local != "" })
	an.extra.Store(true) // the poll sees a new address
	time.Sleep(1200 * time.Millisecond)
	if cli.Restarts() != 0 || dev.Restarts() != 0 || hook.Load() != 0 {
		t.Fatalf("an added address restarted the path: cli %d dev %d hook %d", cli.Restarts(), dev.Restarts(), hook.Load())
	}
}

// An injected notification source (an OS event) with nothing changed does not fire.
func TestT1NotificationWithoutChangeDoesNotFire(t *testing.T) {
	e := testkit.NewNetChange(t)
	ev := make(chan struct{}, 4)
	cfg := fast()
	cfg.NetChange = ev
	cli, _, _, _ := connectedPair(t, e, cfg)
	waitFor(t, "selected pair", func() bool { return cli.Path().Local != "" })
	ev <- struct{}{}
	ev <- struct{}{}
	time.Sleep(600 * time.Millisecond)
	if cli.Restarts() != 0 {
		t.Fatal("notification without a change restarted the path")
	}
	// The same notification after the address really went does fire (OS
	// event faster than the poll).
	e.Move()
	ev <- struct{}{}
	waitRestarts(t, cli, 1, time.Now(), 400*time.Millisecond)
}

// T2: silence for ice_disconnected_ms plus the restart grace, per the grant's
// profile, with no address change anywhere.
//
// The signed minimum bounds silence since the LAST INBOUND packet, not since
// the moment the test blackholes the link: the last keepalive or consent
// exchange may have arrived up to one keepalive interval (more if the host is
// starved) before Blackhole. "stale" first silences the link for a while
// without any restart so the last inbound is deliberately old at t0.
func TestT2SilenceFollowsGrantLiveness(t *testing.T) {
	cases := []struct {
		name     string
		live     grant.Liveness
		stale    time.Duration
		min, max time.Duration
	}{
		{"fast", grant.LivenessFast, 0, 1500 * time.Millisecond, 2700 * time.Millisecond},
		{"custom", grant.Liveness{ICEKeepaliveMs: 250, ICEDisconnectedMinMs: 600, ICEDisconnectedMaxMs: 600, RestartGraceMs: 0}, 0, 600 * time.Millisecond, 1500 * time.Millisecond},
		{"custom_stale_last_inbound", grant.Liveness{ICEKeepaliveMs: 250, ICEDisconnectedMinMs: 600, ICEDisconnectedMaxMs: 600, RestartGraceMs: 0}, 400 * time.Millisecond, 600 * time.Millisecond, 1500 * time.Millisecond},
		{"economy", grant.LivenessEconomy, 0, 5000 * time.Millisecond, 7500 * time.Millisecond},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := testkit.NewNetChange(t)
			cli, _, _, _ := connectedPair(t, e, path.ICEConfig{Liveness: c.live})
			waitFor(t, "selected pair", func() bool { return cli.Path().Local != "" })
			time.Sleep(300 * time.Millisecond)
			if c.stale > 0 {
				e.SetLoss(100) // inbound stops now; below the threshold, so no restart yet
				time.Sleep(c.stale)
				if cli.Restarts() != 0 {
					t.Fatalf("restart during the %v pre-silence", c.stale)
				}
			}
			t0 := time.Now()
			e.Blackhole(30 * time.Second)
			var lastRx time.Time
			for cli.Restarts() < 1 {
				if l := path.LastInbound(cli); l.After(lastRx) {
					lastRx = l
				}
				if time.Since(t0) > c.max+2*time.Second {
					t.Fatalf("no restart within %v", c.max+2*time.Second)
				}
				time.Sleep(2 * time.Millisecond)
			}
			end := time.Now()
			d := end.Sub(t0)
			if lastRx.IsZero() || lastRx.After(end) {
				t.Fatalf("no usable last-inbound sample: %v", lastRx)
			}
			if silence := end.Sub(lastRx); silence < c.min {
				t.Fatalf("T2 restart after %v of inbound silence (%v after blackhole), want >= %v", silence, d, c.min)
			}
			if d > c.max {
				t.Fatalf("T2 restart %v after blackhole, want <= %v", d, c.max)
			}
		})
	}
}

// A short outage is survived: the restarted generation keeps probing through
// the dead path (>= 3 s of checks) and no restart storm follows.
func TestShortBlackholeRecoversWithoutStorm(t *testing.T) {
	e := testkit.NewNetChange(t)
	cli, dev, _, _ := connectedPair(t, e, fast())
	waitFor(t, "selected pair", func() bool { return cli.Path().Local != "" })
	t0 := time.Now()
	e.Blackhole(2500 * time.Millisecond)
	awaitPathGen(t, cli, 1, 10*time.Second)
	if d := time.Since(t0); d > 4*time.Second {
		t.Fatalf("recovered after %v", d)
	}
	time.Sleep(3 * time.Second)
	if cli.Restarts() > 2 || dev.Restarts() > 2 {
		t.Fatalf("restart storm: cli %d dev %d", cli.Restarts(), dev.Restarts())
	}
}

// A lossy but alive path does not restart under Fast liveness.
func TestLossyButAliveDoesNotRestart(t *testing.T) {
	e := testkit.NewNetChange(t)
	cli, dev, _, _ := connectedPair(t, e, fast())
	waitFor(t, "selected pair", func() bool { return cli.Path().Local != "" })
	e.SetLoss(10)
	// Keep this an alive-path test, not a probabilistic assertion that an idle
	// path never loses consecutive keepalives. Random loss can legitimately
	// cause the latter to exceed the signed silence threshold.
	stop := make(chan struct{})
	defer close(stop)
	for _, p := range []*path.ICEPath{cli, dev} {
		go func() {
			b := make([]byte, 1200)
			for {
				if _, _, err := p.ReadFrom(b); err != nil {
					return
				}
			}
		}()
		go func() {
			tick := time.NewTicker(20 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
					_, _ = p.WriteTo([]byte("alive"), path.VirtualRemote())
				}
			}
		}()
	}
	time.Sleep(12 * time.Second)
	if cli.Restarts() != 0 || dev.Restarts() != 0 {
		t.Fatalf("restarts under 10%% loss: cli %d dev %d", cli.Restarts(), dev.Restarts())
	}
}

// Either side may restart: a device-initiated restart is cur+1, the client
// follows and the path recovers.
func TestDeviceInitiatedRestart(t *testing.T) {
	e := testkit.NewNetChange(t)
	cli, dev, _, _ := connectedPair(t, e, fast())
	waitFor(t, "selected pair", func() bool { return cli.Path().Local != "" })
	path.LocalRestart(dev, "test")
	awaitPathGen(t, cli, 1, 5*time.Second)
	awaitPathGen(t, dev, 1, 5*time.Second)
	if cli.Generation() != 1 || dev.Generation() != 1 || cli.Restarts() != 1 || dev.Restarts() != 1 {
		t.Fatalf("gen cli %d dev %d restarts cli %d dev %d", cli.Generation(), dev.Generation(), cli.Restarts(), dev.Restarts())
	}
}

// Glare: both sides restart before either frame arrives. They converge on one
// generation without a second round.
func TestGlareConverges(t *testing.T) {
	e := testkit.NewNetChange(t)
	cli, dev, cs, ds := connectedPair(t, e, fast())
	waitFor(t, "selected pair", func() bool { return cli.Path().Local != "" })
	cs.hold.Store(true)
	ds.hold.Store(true)
	path.LocalRestart(cli, "glare")
	path.LocalRestart(dev, "glare")
	if cli.Generation() != 1 || dev.Generation() != 1 {
		t.Fatalf("gen cli %d dev %d", cli.Generation(), dev.Generation())
	}
	cs.release()
	ds.release()
	awaitPathGen(t, cli, 1, 5*time.Second)
	awaitPathGen(t, dev, 1, 5*time.Second)
	time.Sleep(2500 * time.Millisecond)
	if cli.Generation() != 1 || dev.Generation() != 1 || cli.Restarts() != 1 || dev.Restarts() != 1 {
		t.Fatalf("second round after glare: gen cli %d dev %d restarts cli %d dev %d", cli.Generation(), dev.Generation(), cli.Restarts(), dev.Restarts())
	}
}

// Glare where the client's frame is lost: the device's frame makes the client
// resend its own, so the generation completes without another restart.
func TestGlareWithLostFrameResends(t *testing.T) {
	e := testkit.NewNetChange(t)
	cli, dev, cs, ds := connectedPair(t, e, fast())
	waitFor(t, "selected pair", func() bool { return cli.Path().Local != "" })
	cs.down.Store(true) // the client's first restart frame is lost
	ds.hold.Store(true)
	path.LocalRestart(cli, "glare")
	path.LocalRestart(dev, "glare")
	cs.down.Store(false)
	ds.release()
	awaitPathGen(t, cli, 1, 4*time.Second)
	awaitPathGen(t, dev, 1, 4*time.Second)
	if cli.Generation() != 1 || dev.Generation() != 1 || cli.Restarts() != 1 || dev.Restarts() != 1 {
		t.Fatalf("gen cli %d dev %d restarts cli %d dev %d", cli.Generation(), dev.Generation(), cli.Restarts(), dev.Restarts())
	}
}

// Section 6.2 rules 1 and 2: the restart frame goes out before any candidate
// of the new generation, without waiting for gathering to finish.
func TestRestartFrameBeforeCandidates(t *testing.T) {
	e := testkit.NewNetChange(t)
	relay := e.AddTURN(t)
	cfg := fast()
	cfg.Servers, cfg.AllowRelay = []grant.ICEServer{relay}, true
	cli, _, cs, _ := connectedPair(t, e, cfg)
	waitFor(t, "selected pair", func() bool { return cli.Path().Local != "" })
	path.LocalRestart(cli, "test")
	waitFor(t, "g=1 candidates", func() bool {
		cs.mu.Lock()
		defer cs.mu.Unlock()
		n := 0
		for _, f := range cs.out {
			if f.G == 1 && f.T == "cand" {
				n++
			}
		}
		return n > 0
	})
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for _, f := range cs.out {
		if f.G == 1 {
			if f.T != "restart" {
				t.Fatalf("first generation 1 frame is %q", f.T)
			}
			return
		}
	}
}

// An answer that arrives late (signalling outage) must not make the generation
// look stale: the "no valid pair" retry counts from the answer, so the late
// exchange completes without another restart.
func TestLateAnswerDoesNotCauseSecondRestart(t *testing.T) {
	e := testkit.NewNetChange(t)
	cli, dev, cs, _ := connectedPair(t, e, fast())
	waitFor(t, "selected pair", func() bool { return cli.Path().Local != "" })
	cs.hold.Store(true) // the client's side of signalling is down
	e.Move()
	time.Sleep(5 * time.Second) // longer than the retry for an answered generation
	cs.release()
	awaitPathGen(t, cli, 1, 5*time.Second)
	time.Sleep(1500 * time.Millisecond)
	if cli.Generation() != 1 || dev.Generation() != 1 || cli.Restarts() != 1 || dev.Restarts() != 1 {
		t.Fatalf("gen cli %d dev %d restarts cli %d dev %d", cli.Generation(), dev.Generation(), cli.Restarts(), dev.Restarts())
	}
}
