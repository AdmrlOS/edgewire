package path_test

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
)

// TestDirectUpgradeMeasure measures, with the production probe schedule,
// the time from lifting a direct-UDP block to both agents sending on the
// host-host pair, and the probe traffic on a network where only the relay
// works. EW_UPGRADE_MEASURE=1; EW_OUT appends one JSON line per run.
func TestDirectUpgradeMeasure(t *testing.T) {
	if os.Getenv("EW_UPGRADE_MEASURE") == "" {
		t.Skip("EW_UPGRADE_MEASURE=1")
	}
	runs := 20
	// Run i lifts the block at unblock + i/runs of spread, so the runs sample
	// the whole probe interval the unblock falls into.
	type cell struct {
		name            string
		oneWay          time.Duration
		unblock, spread time.Duration // after both agents selected the relay pair
	}
	cells := []cell{{"lan-unblock5-8s", 0, 5 * time.Second, 3 * time.Second},
		{"rtt40-unblock5-8s", 20 * time.Millisecond, 5 * time.Second, 3 * time.Second},
		{"lan-unblock300-330s", 0, 300 * time.Second, 30 * time.Second}}
	if f := os.Getenv("EW_UPGRADE_CELLS"); f != "" {
		var keep []cell
		for _, c := range cells {
			if strings.Contains(f, c.name) {
				keep = append(keep, c)
			}
		}
		cells = keep
	}
	var out *os.File
	if p := os.Getenv("EW_OUT"); p != "" {
		f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		out = f
	}
	for _, c := range cells {
		t.Run(c.name, func(t *testing.T) {
			var ds []time.Duration
			res := make(chan time.Duration, runs)
			for i := 0; i < runs; i++ {
				t.Run(fmt.Sprint(i), func(t *testing.T) {
					t.Parallel()
					u, cli, dev := upPair(t, upOpts{timing: true, oneWay: c.oneWay})
					startPump(t, cli, dev)
					off := c.unblock + c.spread*time.Duration(i)/time.Duration(runs)
					time.Sleep(off)
					u.counts(true)
					p0 := path.UpgradeProbes(cli)
					u.set(false, nil)
					d := waitUntil(t, 40*time.Second, "direct", func() bool { return hostHost(cli.Path()) && hostHost(dev.Path()) })
					rec := map[string]any{"cell": c.name, "run": i, "ms": d.Milliseconds(), "unblock_ms": off.Milliseconds(), "probes_before": p0,
						"restarts": cli.Restarts() + dev.Restarts()}
					if out != nil {
						b, _ := json.Marshal(rec)
						fmt.Fprintln(out, string(b))
					}
					t.Logf("UPGRADE %s", must(json.Marshal(rec)))
					res <- d
				})
			}
			t.Cleanup(func() {
				close(res)
				for d := range res {
					ds = append(ds, d)
				}
				sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
				if len(ds) > 0 {
					t.Logf("UPGRADE_SUMMARY %s n=%d median=%v p95=%v max=%v", c.name, len(ds), ds[len(ds)/2], ds[(len(ds)*95+99)/100-1], ds[len(ds)-1])
				}
			})
		})
	}
	t.Run("relay-only-cost", func(t *testing.T) {
		if os.Getenv("EW_UPGRADE_CELLS") != "" && !strings.Contains(os.Getenv("EW_UPGRADE_CELLS"), "cost") {
			t.Skip()
		}
		u, cli, dev := upPair(t, upOpts{timing: true})
		startPump(t, cli, dev)
		_, better, _ := pairCount(cli)
		u.counts(true)
		var last int64
		for m := 1; m <= 4; m++ {
			time.Sleep(time.Minute)
			_, _, n, b := u.counts(true)
			p := path.UpgradeProbes(cli)
			rec := map[string]any{"cell": "relay-only-cost", "minute": m, "probes": p - last, "wire_stun_chunks": n, "wire_stun_bytes": b, "better_pairs": better,
				"events_relayed": cli.Path().Kind.Relayed() && dev.Path().Kind.Relayed()}
			last = p
			if out != nil {
				bs, _ := json.Marshal(rec)
				fmt.Fprintln(out, string(bs))
			}
			t.Logf("UPGRADE %s", must(json.Marshal(rec)))
		}
	})
}

func must(b []byte, _ error) string { return string(b) }
