package path_test

import (
	"context"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/internal/transportcfg"
)

// A relay-only client has nothing better to wait for: no host or server-
// reflexive pair can exist, so pion's 2 s relay acceptance wait (it exists so
// a direct pair can win) only delays setup. Measured on the netem harness:
// relay-only ICE took 2.26 s at 0 ms added delay, 2.0 s of it that wait.
func TestRelayOnlyNominatesFirstValidRelayPair(t *testing.T) {
	nc := testkit.NewNetChange(t)
	servers := []transportcfg.ICEServer{nc.AddTURN(t)}
	dev, err := path.NewICE(path.ICEConfig{Servers: servers, AllowRelay: true, Net: nc.Dev, RelayOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := path.NewICE(path.ICEConfig{Servers: servers, AllowRelay: true, Controlling: true, Net: nc.Cli, RelayOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close(); dev.Close() })
	cs, ds := signal.NewMemPair()
	ctx := context.Background()
	dev.WaitGathered(ctx, path.GatherWait)
	if err := dev.Start(ctx, ds, nil); err != nil {
		t.Fatal(err)
	}
	info, _ := dev.Local()
	t0 := time.Now()
	if err := cli.Start(ctx, cs, &info); err != nil {
		t.Fatal(err)
	}
	if err := cli.Wait(ctx, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d > 1200*time.Millisecond {
		t.Fatalf("relay-only ICE took %v to connect; the relay acceptance wait should not apply", d)
	}
	if k := cli.Path().Kind; k != path.RelayUDP {
		t.Fatalf("path %v, want relay_udp", k)
	}
}
