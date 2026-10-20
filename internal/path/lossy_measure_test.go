package path_test

import (
	"fmt"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"os"
	"testing"
	"time"
)

func TestFastEighteenPercentMeasurements(t *testing.T) {
	if os.Getenv("EW_MEASURE_FAST") == "" {
		t.Skip("EW_MEASURE_FAST=1")
	}
	for _, rtt := range []time.Duration{150, 600} {
		for _, traffic := range []bool{false, true} {
			t.Run(fmt.Sprintf("rtt%d/traffic%v", rtt, traffic), func(t *testing.T) {
				e := testkit.NewNetChangeDelay(t, rtt*time.Millisecond/2)
				cli, dev, _, _ := connectedPair(t, e, fast())
				waitFor(t, "selected pair", func() bool { return cli.Path().Local != "" })
				model, _ := testkit.NewLossModel(.18, 1, 42)
				e.SetLossModel(model)
				stop := make(chan struct{})
				defer close(stop)
				if traffic {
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
									p.WriteTo([]byte("alive"), path.VirtualRemote())
								}
							}
						}()
					}
				}
				time.Sleep(30 * time.Second)
				t.Logf("FAST rtt_ms=%d traffic=%v seconds=30 client_restarts=%d device_restarts=%d", rtt, traffic, cli.Restarts(), dev.Restarts())
			})
		}
	}
}
