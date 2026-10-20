package path_test

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	grant "github.com/AdmrlOS/edgewire/internal/transportcfg"
)

func TestTransportLivenessMeasurements(t *testing.T) {
	if os.Getenv("EW_LIVENESS_GATE") == "" {
		t.Skip("EW_LIVENESS_GATE=1")
	}
	for _, rtt := range []int{40, 150, 600} {
		for _, loss := range []float64{0, .1, .18} {
			for _, seed := range []int64{42, 43, 44} {
				for _, loaded := range []bool{false, true} {
					t.Run(fmt.Sprintf("rtt%d/loss%.2f/seed%d/loaded%v", rtt, loss, seed, loaded), func(t *testing.T) {
						t.Parallel()
						env := testkit.NewNetChangeProfile(t, testkit.LossProfile{RTT: time.Duration(rtt) * time.Millisecond, Jitter: 5 * time.Millisecond})
						cli, dev, _, _ := connectedPair(t, env, path.ICEConfig{Liveness: grant.LivenessFast})
						model, _ := testkit.NewLossModel(loss, 1, seed)
						env.SetLossModel(model)
						stop := make(chan struct{})
						if loaded {
							for _, p := range []*path.ICEPath{cli, dev} {
								go func() {
									buf := make([]byte, 1200)
									for {
										if _, _, err := p.ReadFrom(buf); err != nil {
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
						}
						time.Sleep(60 * time.Second)
						close(stop)
						t.Logf("LIVENESS loaded=%v seconds=60 seed=%d loss=%g rtt_ms=%d cli_restarts=%d dev_restarts=%d", loaded, seed, loss, rtt, cli.Restarts(), dev.Restarts())
					})
				}
			}
		}
	}
}
