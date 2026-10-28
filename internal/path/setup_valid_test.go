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

func TestAutoTransfersBeforeRelayNomination(t *testing.T) {
	nc := testkit.NewNetChange(t)
	servers := []transportcfg.ICEServer{nc.AddTURN(t)}
	dev, err := path.NewICE(path.ICEConfig{Servers: servers, AllowRelay: true, Net: nc.Dev, RelayOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	// Auto acceptance waits must remain intact; only relay candidates can reach it.
	cli, err := path.NewICE(path.ICEConfig{Servers: servers, AllowRelay: true, Net: nc.Cli, Controlling: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close(); dev.Close() })
	cs, ds := signal.NewMemPair()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dev.WaitGathered(ctx, path.GatherWait)
	if err = dev.Start(ctx, ds, nil); err != nil {
		t.Fatal(err)
	}
	info, _ := dev.Local()
	start := time.Now()
	if err = cli.Start(ctx, cs, &info); err != nil {
		t.Fatal(err)
	}
	if err = cli.WaitValid(ctx, time.Second); err != nil {
		t.Fatalf("usable relay blocked by nomination: %v", err)
	}
	if cli.Connected() {
		t.Fatal("auto relay nomination delay was removed")
	}
	if cli.Path().Kind != path.RelayUDP {
		t.Fatalf("early path misclassified: %+v", cli.Path())
	}
	if _, err = cli.WriteTo([]byte("early"), nil); err != nil {
		t.Fatal(err)
	}
	_ = dev.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 32)
	n, _, err := dev.ReadFrom(b)
	if err != nil || string(b[:n]) != "early" {
		t.Fatalf("pre-nomination data: %q %v", b[:n], err)
	}
	if time.Since(start) > 1500*time.Millisecond {
		t.Fatal("early data waited for nomination")
	}
}
