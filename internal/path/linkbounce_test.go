package path_test

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/pion/transport/v5"
)

// Keep the address configured while the link is down, as on a real link bounce.
type linkNet struct {
	transport.Net
	down atomic.Bool
}

func (n *linkNet) Interfaces() ([]*transport.Interface, error) {
	ifs, err := n.Net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []*transport.Interface
	for _, i := range ifs {
		meta := i.Interface
		if n.down.Load() {
			meta.Flags &^= net.FlagUp
		}
		c := transport.NewInterface(meta)
		as, _ := i.Addrs()
		for _, a := range as {
			c.AddAddress(a)
		}
		out = append(out, c)
	}
	return out, nil
}

// Device-side T1 gathers with no usable interface. Signalling is severed for
// the outage; replay on reconnect answers that empty-candidate generation.
// Restoration of the SAME address must regather, not wait four seconds.
func TestDeviceLinkBounceSameAddress(t *testing.T) { testDeviceLinkBounce(t, false) }

func TestDeviceLinkBounceAnsweredDuringOutage(t *testing.T) { testDeviceLinkBounce(t, true) }

func testDeviceLinkBounce(t *testing.T, earlyAnswer bool) {
	for _, seconds := range []int{1, 3, 6} {
		t.Run(fmt.Sprint(seconds), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := testkit.NewNetChangeDelay(t, 20*time.Millisecond)
				dn := &linkNet{Net: e.Dev}
				watchCtx, stopWatch := context.WithCancel(context.Background())
				defer stopWatch()
				events := path.WatchInterfaces(watchCtx, dn, func(string) bool { return true }, path.WatchInterval)
				var hooks atomic.Int32
				dev, err := path.NewICE(path.ICEConfig{Net: dn, NetChange: events, OnNetChange: func() { hooks.Add(1) }})
				if err != nil {
					t.Fatal(err)
				}
				cli, err := path.NewICE(path.ICEConfig{Net: e.Cli, Controlling: true})
				if err != nil {
					t.Fatal(err)
				}
				defer dev.Close()
				defer cli.Close()
				c, s := signal.NewMemPair()
				cs, ds := &lossySig{Signaler: c}, &lossySig{Signaler: s}
				ctx := context.Background()
				dev.WaitGathered(ctx, path.GatherWait)
				if err := dev.Start(ctx, ds, nil); err != nil {
					t.Fatal(err)
				}
				info, _ := dev.Local()
				if err := cli.Start(ctx, cs, &info); err != nil {
					t.Fatal(err)
				}
				if err := cli.Wait(ctx, 5*time.Second); err != nil {
					t.Fatal(err)
				}
				if err := dev.Wait(ctx, 5*time.Second); err != nil {
					t.Fatal(err)
				}
				waitFor(t, "selected pair", func() bool { return dev.Path().Local != "" })
				cs.down.Store(!earlyAnswer)
				ds.down.Store(!earlyAnswer)
				dn.down.Store(true)
				e.CutDirect()
				downAt := time.Now()
				waitRestarts(t, dev, 1, downAt, 500*time.Millisecond)
				time.Sleep(time.Until(downAt.Add(time.Duration(seconds) * time.Second)))
				dn.down.Store(false)
				e.RestoreDirect()
				cs.down.Store(false)
				ds.down.Store(false)
				upAt := time.Now()
				// Same reconnect replay performed by device.Server.Reconnected.
				if err := dev.Resend(); err != nil {
					t.Fatal(err)
				}
				awaitPathGen(t, dev, 1, 440*time.Millisecond)
				awaitPathGen(t, cli, 1, 440*time.Millisecond)
				elapsed := time.Since(upAt)
				if elapsed > 440*time.Millisecond {
					t.Fatalf("recovery after link up %v exceeds outage+0.4s +40ms RTT", elapsed)
				}
				if hooks.Load() < 2 {
					t.Fatalf("T1 signalling hooks=%d, want down and up", hooks.Load())
				}
				if !earlyAnswer && (dev.Generation() != 1 || cli.Generation() != 1) {
					t.Fatal("link restoration skipped the unanswered generation")
				}
				frames := ds.restartsSent(1)
				for _, f := range frames {
					if f.Ufrag != frames[0].Ufrag || f.Pwd != frames[0].Pwd {
						t.Fatal("regather changed current-generation credentials")
					}
				}
				if _, err := dev.WriteTo([]byte("restored"), path.VirtualRemote()); err != nil {
					t.Fatal(err)
				}
				_ = cli.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				buf := make([]byte, 128)
				n, _, err := cli.ReadFrom(buf)
				if err != nil || string(buf[:n]) != "restored" {
					t.Fatalf("restored data: %q, %v", buf[:n], err)
				}
				gen := dev.Generation()
				time.Sleep(5 * time.Second)
				if dev.Generation() != gen || cli.Generation() != gen {
					t.Fatal("restart storm after bounce")
				}
				t.Logf("bounce=%ds recovery_after_up=%v interruption=%v generation=%d", seconds, elapsed, time.Duration(seconds)*time.Second+elapsed, dev.Generation())
			})
		})
	}
}
