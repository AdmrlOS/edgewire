package path_test

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/internal/transportcfg"
	"github.com/pion/ice/v4"
)

// upNet blocks client<->device traffic that does not go through the TURN
// server (direct UDP blocked by a middlebox) and counts what crosses the LAN.
type upNet struct {
	*testkit.NetChange
	mu        sync.Mutex
	blockAll  bool                // every direct chunk
	blockHost map[string]struct{} // chunks between two of these host candidate addresses
	// Counters of delivered/dropped chunks since the last reset.
	viaTURN, direct  int64 // delivered non-STUN chunks (application data)
	probeDrop, drops int64 // dropped direct STUN chunks and their bytes
}

func isSTUN(b []byte) bool { return len(b) >= 20 && b[0]&0xc0 == 0 && b[4] == 0x21 && b[5] == 0x12 }

func (u *upNet) hook(src, dst *net.UDPAddr, b []byte) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	turn := src.IP.String() == testkit.TURNIP || dst.IP.String() == testkit.TURNIP
	if !turn {
		_, hs := u.blockHost[src.String()]
		_, hd := u.blockHost[dst.String()]
		if u.blockAll || (hs && hd) {
			if isSTUN(b) {
				u.probeDrop++
				u.drops += int64(len(b))
			}
			return false
		}
	}
	if !isSTUN(b) {
		if turn {
			u.viaTURN++
		} else {
			u.direct++
		}
	}
	return true
}

func (u *upNet) set(all bool, host map[string]struct{}) {
	u.mu.Lock()
	u.blockAll, u.blockHost = all, host
	u.mu.Unlock()
}

func (u *upNet) counts(reset bool) (viaTURN, direct, probes, probeBytes int64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	viaTURN, direct, probes, probeBytes = u.viaTURN, u.direct, u.probeDrop, u.drops
	if reset {
		u.viaTURN, u.direct, u.probeDrop, u.drops = 0, 0, 0, 0
	}
	return
}

type upOpts struct {
	cli, dev func(*path.ICEConfig)
	before   func(cli, dev *path.ICEPath)
	timing   bool          // keep the production probe schedule
	oneWay   time.Duration // LAN latency
}

// upPair connects a controlling client and a device on a LAN with a TURN
// server while all direct traffic is blocked, so the session starts relayed.
func upPair(t *testing.T, o upOpts) (u *upNet, cli, dev *path.ICEPath) {
	t.Helper()
	u = &upNet{NetChange: testkit.NewNetChangeDelay(t, o.oneWay), blockAll: true}
	u.SetHook(u.hook)
	srv := []transportcfg.ICEServer{u.AddTURN(t)}
	dcfg := path.ICEConfig{Net: u.Dev, AllowPrivatePeers: true, Servers: srv, AllowRelay: true}
	ccfg := path.ICEConfig{Net: u.Cli, AllowPrivatePeers: true, Servers: srv, AllowRelay: true, Controlling: true}
	if o.dev != nil {
		o.dev(&dcfg)
	}
	if o.cli != nil {
		o.cli(&ccfg)
	}
	var err error
	if dev, err = path.NewICE(dcfg); err != nil {
		t.Fatal(err)
	}
	if cli, err = path.NewICE(ccfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close(); dev.Close() })
	if !o.timing {
		path.SetUpgradeTiming(cli, 300*time.Millisecond, 2*time.Second, time.Second)
	}
	if o.before != nil {
		o.before(cli, dev)
	}
	cs, ds := signal.NewMemPair()
	ctx := context.Background()
	dev.WaitGathered(ctx, path.GatherWait)
	if err := dev.Start(ctx, ds, nil); err != nil {
		t.Fatal(err)
	}
	info, _ := dev.Local()
	if err := cli.Start(ctx, cs, &info); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*path.ICEPath{cli, dev} {
		if err := p.Wait(ctx, 10*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []*path.ICEPath{cli, dev} {
		if !p.Path().Kind.Relayed() {
			t.Fatalf("session did not start relayed: %+v", p.Path())
		}
	}
	return u, cli, dev
}

// pump sends one application datagram every 20 ms in both directions and
// counts what arrives; it stops at test cleanup.
type pump struct{ rx [2]atomic.Int64 }

func startPump(t *testing.T, cli, dev *path.ICEPath) *pump {
	pm := &pump{}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i, p := range []*path.ICEPath{cli, dev} {
		wg.Add(2)
		go func() {
			defer wg.Done()
			b := make([]byte, 1500)
			for {
				if _, _, err := p.ReadFrom(b); err != nil {
					return
				}
				pm.rx[i].Add(1)
			}
		}()
		go func() {
			defer wg.Done()
			tick := time.NewTicker(20 * time.Millisecond)
			defer tick.Stop()
			msg := append([]byte{0x40}, make([]byte, 99)...)
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
					_, _ = p.WriteTo(msg, path.VirtualRemote())
				}
			}
		}()
	}
	t.Cleanup(func() { close(stop); cli.Close(); dev.Close(); wg.Wait() })
	return pm
}

// hostAddrs returns the host candidate addresses of both agents.
func hostAddrs(t *testing.T, ps ...*path.ICEPath) map[string]struct{} {
	m := map[string]struct{}{}
	for _, p := range ps {
		cs, err := p.Agent().GetLocalCandidates()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cs {
			if c.Type() == ice.CandidateTypeHost {
				m[net.JoinHostPort(c.Address(), itoa(c.Port()))] = struct{}{}
			}
		}
	}
	return m
}

func itoa(n int) string { return (&net.UDPAddr{Port: n}).String()[1:] }

// pathEvents records EventPathChanged per side from now on.
type pathEvents struct {
	mu  sync.Mutex
	got map[*path.ICEPath][]path.Event
}

func watchPaths(ps ...*path.ICEPath) *pathEvents {
	w := &pathEvents{got: map[*path.ICEPath][]path.Event{}}
	for _, p := range ps {
		setup := p.Path()
		go func() {
			for e := range p.Events() {
				// The setup selection's own event can still be queued.
				if e.Type != path.EventPathChanged || (e.Generation == 0 && e.Reason == "" && e.Info == setup) {
					continue
				}
				w.mu.Lock()
				w.got[p] = append(w.got[p], e)
				w.mu.Unlock()
			}
		}()
	}
	return w
}

func (w *pathEvents) of(p *path.ICEPath) []path.Event {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]path.Event(nil), w.got[p]...)
}

func hostHost(i path.Info) bool {
	return i.Kind == path.Direct && i.LocalType == "host" && i.RemoteType == "host"
}

// waitFor polls cond every 10 ms and returns the elapsed time.
func waitUntil(t *testing.T, limit time.Duration, what string, cond func() bool) time.Duration {
	t.Helper()
	t0 := time.Now()
	for !cond() {
		if time.Since(t0) > limit {
			t.Fatalf("%s: not within %v", what, limit)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return time.Since(t0)
}

// selectedSends returns the application packets each agent sent on its
// selected pair and on all other pairs.
func selectedSends(p *path.ICEPath) (sel, other uint32) {
	s, ok := p.Agent().GetSelectedCandidatePairStats()
	for _, x := range p.Agent().GetCandidatePairsStats() {
		if ok && x.LocalCandidateID == s.LocalCandidateID && x.RemoteCandidateID == s.RemoteCandidateID {
			sel += x.PacketsSent
		} else {
			other += x.PacketsSent
		}
	}
	return
}

// Direct UDP is blocked at setup, so the session is relayed; once the block
// lifts, both agents move to the host-host pair without an ICE restart, each
// reports one path change, and application data stops crossing the relay.
func TestDirectUpgradeAfterUnblock(t *testing.T) {
	t.Parallel()
	u, cli, dev := upPair(t, upOpts{})
	w := watchPaths(cli, dev)
	pm := startPump(t, cli, dev)
	time.Sleep(time.Second) // relayed traffic for a while
	via, direct, _, _ := u.counts(true)
	if via == 0 || direct != 0 {
		t.Fatalf("before unblock: via TURN %d direct %d", via, direct)
	}
	u.set(false, nil)
	d := waitUntil(t, 3*time.Second, "both sides direct", func() bool { return hostHost(cli.Path()) && hostHost(dev.Path()) })
	t.Logf("time to direct after unblock %v", d)
	time.Sleep(500 * time.Millisecond) // in-flight relay packets and answers drain
	u.counts(true)
	rx0, rx1 := pm.rx[0].Load(), pm.rx[1].Load()
	cs0, _ := selectedSends(cli)
	ds0, _ := selectedSends(dev)
	time.Sleep(time.Second)
	via, direct, _, _ = u.counts(false)
	if via != 0 || direct < 80 {
		t.Fatalf("after the switch: %d application packets via TURN, %d direct, want 0 and ~100", via, direct)
	}
	cs1, _ := selectedSends(cli)
	ds1, _ := selectedSends(dev)
	if cs1-cs0 < 40 || ds1-ds0 < 40 {
		t.Fatalf("selected-pair sends: client +%d device +%d", cs1-cs0, ds1-ds0)
	}
	if pm.rx[0].Load()-rx0 < 40 || pm.rx[1].Load()-rx1 < 40 {
		t.Fatal("data stopped flowing after the switch")
	}
	if cli.Restarts() != 0 || dev.Restarts() != 0 || cli.Generation() != 0 {
		t.Fatalf("upgrade restarted ICE: restarts %d/%d gen %d", cli.Restarts(), dev.Restarts(), cli.Generation())
	}
	// One event per class change, all in generation 0: relay -> host-host,
	// or relay -> srflx -> host-host when the unblock races a sweep.
	for name, p := range map[string]*path.ICEPath{"client": cli, "device": dev} {
		evs := w.of(p)
		if len(evs) < 1 || len(evs) > 2 || !hostHost(evs[len(evs)-1].Info) {
			t.Fatalf("%s path events %+v, want one direct upgrade", name, evs)
		}
		for _, e := range evs {
			if e.Info.Kind.Relayed() || e.Reason != path.ReasonDirectUpgrade || e.Generation != 0 {
				t.Fatalf("%s path events %+v", name, evs)
			}
		}
	}
	// On the best class nothing is probed any more.
	n := path.UpgradeProbes(cli)
	time.Sleep(1500 * time.Millisecond)
	if m := path.UpgradeProbes(cli); m != n {
		t.Fatalf("%d probes on a host-host pair", m-n)
	}
}

// When a host-host and a server-reflexive pair both become valid, the
// upgrade goes straight to host-host; when only server-reflexive works it is
// taken, and host-host replaces it once that works too.
func TestDirectUpgradePrefersHostPair(t *testing.T) {
	t.Parallel()
	t.Run("both valid", func(t *testing.T) {
		t.Parallel()
		u, cli, dev := upPair(t, upOpts{})
		w := watchPaths(cli, dev)
		startPump(t, cli, dev)
		u.set(false, nil)
		waitUntil(t, 3*time.Second, "host-host", func() bool { return hostHost(cli.Path()) && hostHost(dev.Path()) })
		time.Sleep(time.Second)
		// A sweep probes host-host first; only when the unblock lands after
		// that probe was dropped can a server-reflexive pair come first.
		evs := w.of(cli)
		if len(evs) < 1 || len(evs) > 2 || !hostHost(evs[len(evs)-1].Info) {
			t.Fatalf("client path events %+v", evs)
		}
		for _, e := range evs {
			if e.Info.Kind.Relayed() {
				t.Fatalf("moved back to a relay: %+v", evs)
			}
		}
	})
	t.Run("srflx then host", func(t *testing.T) {
		t.Parallel()
		u, cli, dev := upPair(t, upOpts{})
		w := watchPaths(cli, dev)
		startPump(t, cli, dev)
		u.set(false, hostAddrs(t, cli, dev))
		waitUntil(t, 3*time.Second, "srflx direct", func() bool {
			i, j := cli.Path(), dev.Path()
			return i.Kind == path.Direct && !hostHost(i) && j.Kind == path.Direct && !hostHost(j)
		})
		mid := cli.Path()
		u.set(false, nil)
		waitUntil(t, 3*time.Second, "host-host", func() bool { return hostHost(cli.Path()) && hostHost(dev.Path()) })
		time.Sleep(500 * time.Millisecond)
		evs := w.of(cli)
		if len(evs) != 2 || evs[0].Info.Kind != path.Direct || hostHost(evs[0].Info) || !hostHost(evs[1].Info) {
			t.Fatalf("client path events %+v (mid %+v), want srflx then host-host", evs, mid)
		}
		if cli.Restarts() != 0 || dev.Restarts() != 0 {
			t.Fatal("upgrade restarted ICE")
		}
	})
}

// Only the relay works for the whole session: no switch, no flapping, no
// restart, and probing backs off to a bounded rate.
func TestDirectUpgradeRelayOnlyNetwork(t *testing.T) {
	t.Parallel()
	u, cli, dev := upPair(t, upOpts{before: func(cli, _ *path.ICEPath) {
		path.SetUpgradeTiming(cli, 300*time.Millisecond, time.Second, 2*time.Second)
	}})
	w := watchPaths(cli, dev)
	pm := startPump(t, cli, dev)
	u.counts(true)
	time.Sleep(8 * time.Second)
	if evs := append(w.of(cli), w.of(dev)...); len(evs) != 0 {
		t.Fatalf("path changes without a better path: %+v", evs)
	}
	if !cli.Path().Kind.Relayed() || !dev.Path().Kind.Relayed() || cli.Restarts() != 0 || dev.Restarts() != 0 {
		t.Fatalf("path %v/%v restarts %d/%d", cli.Path().Kind, dev.Path().Kind, cli.Restarts(), dev.Restarts())
	}
	if pm.rx[0].Load() < 300 || pm.rx[1].Load() < 300 {
		t.Fatalf("relay data starved: %d/%d", pm.rx[0].Load(), pm.rx[1].Load())
	}
	// Schedule from selection: 0.3 s apart until 1 s, then 0.6, 1.2, 2, 2...
	// within 8 s that is at most about 9 sweeps; each probes the better pairs
	// once and takes at least 200 ms per probe.
	_, all, _ := pairCount(cli)
	_, _, probes, bytes := u.counts(false)
	sent := path.UpgradeProbes(cli)
	t.Logf("relay-only network: %d probes sent (%d dropped on the wire, %d bytes), %d better pairs", sent, probes, bytes, all)
	if sent == 0 || sent > int64(10*all) {
		t.Fatalf("%d probes in 8 s for %d better pairs", sent, all)
	}
}

// pairCount returns the selected class and the number of better pairs.
func pairCount(p *path.ICEPath) (relayed bool, better int, ok bool) {
	sel, ok := p.Agent().GetSelectedCandidatePairStats()
	if !ok {
		return
	}
	locals, _ := p.Agent().GetLocalCandidates()
	remotes, _ := p.Agent().GetRemoteCandidates()
	typ := map[string]ice.CandidateType{}
	for _, c := range locals {
		typ["l"+c.ID()] = c.Type()
	}
	for _, c := range remotes {
		typ["r"+c.ID()] = c.Type()
		if c.Address() == testkit.TURNIP {
			typ["r"+c.ID()] = ice.CandidateTypeRelay
		}
	}
	for _, x := range p.Agent().GetCandidatePairsStats() {
		if x.LocalCandidateID == sel.LocalCandidateID && x.RemoteCandidateID == sel.RemoteCandidateID {
			continue
		}
		if typ["l"+x.LocalCandidateID] != ice.CandidateTypeRelay && typ["r"+x.RemoteCandidateID] != ice.CandidateTypeRelay {
			better++
		}
	}
	return true, better, true
}

// The relay-only policy never leaves the relay, even when direct works.
func TestDirectUpgradeNeverInRelayOnlyPolicy(t *testing.T) {
	t.Parallel()
	u, cli, dev := upPair(t, upOpts{cli: func(c *path.ICEConfig) { c.RelayOnly = true }})
	w := watchPaths(cli, dev)
	startPump(t, cli, dev)
	u.set(false, nil)
	time.Sleep(3 * time.Second)
	if path.UpgradeProbes(cli) != 0 || len(w.of(cli)) != 0 || len(w.of(dev)) != 0 || !cli.Path().Kind.Relayed() || !dev.Path().Kind.Relayed() {
		t.Fatalf("relay only moved: probes %d events %d/%d path %v/%v", path.UpgradeProbes(cli), len(w.of(cli)), len(w.of(dev)), cli.Path().Kind, dev.Path().Kind)
	}
}

// Mixed versions. A device without the change still follows the client's
// renomination (pion handles the nomination attribute on the controlled side);
// a client without it never probes, so the session stays relayed and healthy.
func TestDirectUpgradeOldPeer(t *testing.T) {
	t.Parallel()
	t.Run("old device", func(t *testing.T) {
		t.Parallel()
		u, cli, dev := upPair(t, upOpts{before: func(_, dev *path.ICEPath) { path.SetLegacyPairEvents(dev) }})
		w := watchPaths(cli, dev)
		pm := startPump(t, cli, dev)
		u.set(false, nil)
		waitUntil(t, 3*time.Second, "both sides direct", func() bool { return hostHost(cli.Path()) && hostHost(dev.Path()) })
		time.Sleep(time.Second)
		u.counts(true)
		r0 := pm.rx[1].Load()
		time.Sleep(time.Second)
		if via, _, _, _ := u.counts(false); via != 0 || pm.rx[1].Load()-r0 < 40 {
			t.Fatalf("old device: %d packets still relayed, %d received", via, pm.rx[1].Load()-r0)
		}
		if n := len(w.of(dev)); n != 1 {
			t.Fatalf("old device saw %d path changes, want 1", n)
		}
	})
	t.Run("old client", func(t *testing.T) {
		t.Parallel()
		u, cli, dev := upPair(t, upOpts{cli: func(c *path.ICEConfig) { c.NoDirectUpgrade = true }})
		w := watchPaths(cli, dev)
		pm := startPump(t, cli, dev)
		u.set(false, nil)
		time.Sleep(4 * time.Second)
		if !cli.Path().Kind.Relayed() || !dev.Path().Kind.Relayed() || len(w.of(cli))+len(w.of(dev)) != 0 || path.UpgradeProbes(cli) != 0 {
			t.Fatalf("old client: path %v/%v events %d/%d", cli.Path().Kind, dev.Path().Kind, len(w.of(cli)), len(w.of(dev)))
		}
		if pm.rx[0].Load() < 150 || pm.rx[1].Load() < 150 || cli.Restarts()+dev.Restarts() != 0 {
			t.Fatal("old client: session unhealthy")
		}
	})
}

// After an upgrade, a restart (trigger T1/T2) still follows the generation
// rules and the next generation upgrades again.
func TestDirectUpgradeThenRestart(t *testing.T) {
	t.Parallel()
	u, cli, dev := upPair(t, upOpts{})
	startPump(t, cli, dev)
	u.set(false, nil)
	waitUntil(t, 3*time.Second, "direct", func() bool { return hostHost(cli.Path()) && hostHost(dev.Path()) })
	u.set(true, nil)
	path.LocalRestart(cli, "test")
	waitUntil(t, 8*time.Second, "relayed generation 1", func() bool {
		return cli.Generation() == 1 && dev.Generation() == 1 && cli.Connected() && cli.Path().Kind.Relayed() && dev.Path().Kind.Relayed()
	})
	u.set(false, nil)
	waitUntil(t, 4*time.Second, "direct in generation 1", func() bool { return hostHost(cli.Path()) && hostHost(dev.Path()) })
	if cli.Generation() != 1 || dev.Generation() != 1 {
		t.Fatalf("generation %d/%d", cli.Generation(), dev.Generation())
	}
}
