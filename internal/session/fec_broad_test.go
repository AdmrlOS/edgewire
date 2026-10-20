package session

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/testkit"
)

// TestFECBroad is coding isolation, not QUIC or a fitted feedback controller.
// Both coders use the same oracle controller and deterministic packet erasures.
func TestFECBroad(t *testing.T) {
	if os.Getenv("EW_FEC_BROAD") == "" {
		t.Skip("EW_FEC_BROAD=1")
	}
	// Resume interrupted matrices without truncating completed cells.
	type cell struct {
		Coder string  `json:"coder"`
		Phase string  `json:"phase"`
		Rate  int     `json:"rate"`
		Size  int     `json:"size"`
		RTT   int     `json:"rtt_ms"`
		Loss  float64 `json:"loss"`
		Burst float64 `json:"burst"`
		Seed  int64   `json:"seed"`
	}
	done := map[cell]bool{}
	if b, err := os.ReadFile(os.Getenv("EW_FEC_RESULTS")); err == nil {
		for _, line := range bytes.Split(b, []byte{'\n'}) {
			var row cell
			if json.Unmarshal(line, &row) == nil {
				done[row] = true
			}
		}
	}
	f, err := os.OpenFile(os.Getenv("EW_FEC_RESULTS"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, rate := range []int{100, 1000} {
		for _, size := range []int{256, 1100} {
			for _, rtt := range []int{40, 150, 300, 600} {
				for _, p := range []float64{.05, .10, .18} {
					for _, burst := range []float64{1, 3, 5} {
						for seed := int64(1); seed <= 5; seed++ {
							for _, name := range []string{"cauchy", "rlc"} {
								if done[cell{name, "startup", rate, size, rtt, p, burst, seed}] && done[cell{name, "steady", rate, size, rtt, p, burst, seed}] {
									continue
								}
								ctl := newLossyControl(FlowOpen{LossPPM: 1000, LatMs: 300, OvhPPM: 1000000})
								ctl.p, ctl.burst, ctl.interval = p, burst, time.Second/time.Duration(rate)
								k, m, unmet := ctl.chooseMDS(size)
								if k == 0 {
									t.Fatal("no code")
								}
								w := min(64, max(1, int((290*time.Millisecond)/ctl.interval)))
								model, _ := testkit.NewLossModel(p, burst, seed)
								type event struct {
									at     float64
									id, n  int
									key    uint16
									repair bool
									body   []byte
								}
								var events []event
								n := 62 * rate
								src := make([][]byte, n)
								for i := range src {
									src[i] = shard(make([]byte, size))
									src[i][2] = byte(i)
									src[i][3] = byte(i >> 8)
								}
								var encode, decode time.Duration
								parity := make([]int, n)
								arrival := func(send float64) float64 { return send + float64(rtt)/2000 }
								add := func(e event) { events = append(events, e) }
								if name == "rlc" {
									ratio := 0.0
									key := uint16(0)
									for i := 0; i < n; i++ {
										at := arrival(float64(i) / float64(rate))
										add(event{at: at, id: i, body: src[i]})
										ratio += float64(m) / float64(k)
										for ratio >= 1 {
											ratio--
											start := max(0, i-w+1)
											begin := time.Now()
											body := rlcRepair(src[start:i+1], key)
											encode += time.Since(begin)
											parity[i] += len(body)
											add(event{at: at, id: start, n: i - start + 1, key: key, repair: true, body: body})
											key++
										}
									}
								} else {
									c, _ := newCauchy(k, m)
									for start := 0; start < n; start += k {
										end := min(start+k, n)
										data := make([][]byte, k)
										copy(data, src[start:end])
										for i := end - start; i < k; i++ {
											data[i] = make([]byte, size+2)
										}
										for i := start; i < end; i++ {
											add(event{at: arrival(float64(i) / float64(rate)), id: i, body: src[i]})
										}
										begin := time.Now()
										repairs, e := c.Encode(data)
										encode += time.Since(begin)
										if e != nil {
											t.Fatal(e)
										}
										// Match the sender's burst spacing within its remaining T.
										gap := 0.0
										if burst > 1.5 && m > 1 {
											gap = min(burst/float64(rate), max(0, .3-float64(k-1)/float64(rate))/float64(m-1))
										}
										for j, b := range repairs {
											parity[end-1] += len(b)
											add(event{at: arrival(float64(end-1)/float64(rate) + float64(j)*gap), id: start, n: j, repair: true, body: b})
										}
									}
								}
								sort.SliceStable(events, func(i, j int) bool { return events[i].at < events[j].at })
								at := make([]float64, n)
								for i := range at {
									at[i] = -1
								}
								d := newRLCDecoder(64)
								type group struct{ data, parity [][]byte }
								groups := map[int]*group{}
								c, _ := newCauchy(k, m)
								for _, e := range events {
									if model.Drop() {
										continue
									}
									begin := time.Now()
									if name == "rlc" {
										if e.repair {
											_ = d.repair(uint32(e.id), e.n, e.key, e.body)
										} else {
											d.source(uint32(e.id), e.body)
										}
										for id := range d.known {
											if int(id) < n && at[id] < 0 {
												at[id] = e.at
											}
										}
									} else {
										start := e.id / k * k
										g := groups[start]
										if g == nil {
											g = &group{make([][]byte, k), make([][]byte, m)}
											groups[start] = g
											for j := max(0, n-start); j < k; j++ {
												g.data[j] = make([]byte, size+2)
											}
										}
										if e.repair {
											g.parity[e.n] = e.body
										} else {
											g.data[e.id-start] = e.body
											at[e.id] = e.at
										}
										if c.Reconstruct(g.data, g.parity) == nil {
											for j, b := range g.data {
												if start+j < n && b != nil && at[start+j] < 0 {
													at[start+j] = e.at
												}
											}
										}
									}
									decode += time.Since(begin)
								}
								// Model ordered delivery with the same gap-hold semantics, separating startup
								// positions from the next 60 seconds. Delay is extra over propagation.
								ordered := make([]float64, n)
								head := 0.0
								for i, a := range at {
									nominal := arrival(float64(i) / float64(rate))
									if a < 0 || a-nominal > .3 {
										ordered[i] = -1
										head = max(head, nominal+.3)
									} else {
										head = max(head, a)
										ordered[i] = head - nominal
									}
								}
								for _, phase := range []string{"startup", "steady"} {
									lo, hi := 0, 2*rate
									if phase == "steady" {
										lo, hi = 2*rate, n
									}
									var lat []float64
									bytes := 0
									for i := lo; i < hi; i++ {
										bytes += parity[i]
										if ordered[i] >= 0 {
											lat = append(lat, ordered[i]*1000)
										}
									}
									sort.Float64s(lat)
									p50, p99 := 0.0, 0.0
									if len(lat) > 0 {
										p50 = lat[len(lat)/2]
										p99 = lat[(len(lat)-1)*99/100]
									}
									row := map[string]any{"coder": name, "phase": phase, "rate": rate, "size": size, "rtt_ms": rtt, "loss": p, "burst": burst, "seed": seed, "sent": hi - lo, "delivered": len(lat), "residual": 1 - float64(len(lat))/float64(hi-lo), "overhead": float64(bytes) / float64((hi-lo)*size), "p50_ms": p50, "p99_ms": p99, "encode_ns_msg": float64(encode.Nanoseconds()) / float64(n), "decode_ns_msg": float64(decode.Nanoseconds()) / float64(n), "k": k, "m": m, "window": w, "model_unmet": unmet}
									if err := enc.Encode(row); err != nil {
										t.Fatal(err)
									}
								}
							}
						}
					}
				}
			}
		}
	}
	fmt.Println("FEC_BROAD complete")
}
