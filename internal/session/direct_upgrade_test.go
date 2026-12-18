package session

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/accounting"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/internal/transportcfg"
)

// A session that started on TURN because direct UDP was blocked moves to the
// direct path once the block lifts (spec/paths.md section 3.1): the open
// stream keeps echoing with no reset, both sides kick once, and payload and
// wire accounting attribute bytes to "direct" from the switch on.
func TestSessionDirectUpgradeKeepsStream(t *testing.T) {
	e := testkit.NewNetChange(t)
	var mu sync.Mutex
	blocked := true
	var relayed int64 // application chunks via TURN after the switch
	switched := false
	e.SetHook(func(src, dst *net.UDPAddr, b []byte) bool {
		mu.Lock()
		defer mu.Unlock()
		turn := src.IP.String() == testkit.TURNIP || dst.IP.String() == testkit.TURNIP
		if blocked && !turn {
			return false
		}
		if switched && turn && len(b) > 0 && b[0]&0xc0 != 0 {
			relayed++
		}
		return true
	})
	srv := []transportcfg.ICEServer{e.AddTURN(t)}
	dev, err := path.NewICE(path.ICEConfig{Net: e.Dev, AllowPrivatePeers: true, Servers: srv, AllowRelay: true})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := path.NewICE(path.ICEConfig{Net: e.Cli, AllowPrivatePeers: true, Servers: srv, AllowRelay: true, Controlling: true})
	if err != nil {
		t.Fatal(err)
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
		if !p.Path().Kind.Relayed() {
			t.Fatalf("did not start relayed: %+v", p.Path())
		}
	}
	cm, dm := path.NewMeter(cli), path.NewMeter(dev)
	pay := new(accounting.Counters)
	p := mustPair(t, pairOpts{
		paths:  func(testing.TB) (path.PathConn, path.PathConn) { return cm, dm },
		cliMod: func(c *Config) { c.Meter = cm },
		devMod: func(c *Config) { c.Meter = dm; c.Payload = pay },
	})
	go echoServer(p.dev)
	s, err := p.cli.OpenStream(ctx10(t), "echo")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	msg := make([]byte, 512)
	echo := func(i int) {
		t.Helper()
		msg[0] = byte(i)
		_ = s.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := s.Write(msg); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(s, got); err != nil || got[0] != byte(i) {
			t.Fatalf("echo %d: %v", i, err)
		}
	}
	for i := 0; i < 25; i++ {
		echo(i)
		time.Sleep(20 * time.Millisecond)
	}
	relayBefore := pay.Bytes(path.RelayUDP.String(), false)
	directBefore := pay.Bytes(path.Direct.String(), false)
	if relayBefore == 0 || directBefore != 0 {
		t.Fatalf("before the unblock: relay %d direct %d", relayBefore, directBefore)
	}
	mu.Lock()
	blocked = false
	mu.Unlock()
	t0 := time.Now()
	i := 25
	for !(cli.Path().Kind == path.Direct && dev.Path().Kind == path.Direct) {
		if time.Since(t0) > 4*time.Second {
			t.Fatalf("no upgrade: %+v / %+v", cli.Path(), dev.Path())
		}
		echo(i)
		i++
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("direct after %v", time.Since(t0))
	time.Sleep(1500 * time.Millisecond) // stray answers, reassertion
	mu.Lock()
	switched = true
	mu.Unlock()
	relayAt, directAt := pay.Bytes(path.RelayUDP.String(), false), pay.Bytes(path.Direct.String(), false)
	wireAt := dm.Bytes(path.Direct, true)
	for j := 0; j < 50; j++ {
		echo(i + j)
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	r := relayed
	mu.Unlock()
	if r != 0 {
		t.Fatalf("%d QUIC packets still crossed the relay after the switch", r)
	}
	if got := pay.Bytes(path.RelayUDP.String(), false); got != relayAt {
		t.Fatalf("payload billed as relay after the switch: %d -> %d", relayAt, got)
	}
	if got := pay.Bytes(path.Direct.String(), false); got-directAt < 50*512 {
		t.Fatalf("direct payload +%d, want >= %d", got-directAt, 50*512)
	}
	if dm.Bytes(path.Direct, true) <= wireAt {
		t.Fatal("device wire tx not counted as direct")
	}
	if cs, ds := p.cli.Stats(), p.dev.Stats(); cs.KicksSent != 1 || ds.KicksSent != 1 || ds.KicksRecv != 1 || cs.KicksRecv != 1 {
		t.Fatalf("kicks: client sent %d recv %d, device sent %d recv %d; want one each", cs.KicksSent, cs.KicksRecv, ds.KicksSent, ds.KicksRecv)
	}
	if cli.Restarts() != 0 || dev.Restarts() != 0 {
		t.Fatal("upgrade restarted ICE")
	}
	if st := p.cli.State(); st != StateEstablished {
		t.Fatalf("client state %v", st)
	}
}
