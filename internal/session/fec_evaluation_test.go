package session

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/testkit"
)

type fecMeasurement struct {
	Profile                                              string `json:"profile"`
	Coder                                                string `json:"coder"`
	Rate, Size, K, M, Window, Tms                        int
	L                                                    float64
	Sent, Delivered                                      int
	Residual, Overhead, P50ms, P99ms, EncodeNS, DecodeNS float64
}

// TestFECEvaluation isolates coding from QUIC. No congestion controller is
// bypassed in production: these are symbol erasures, not a transport benchmark.
func TestFECEvaluation(t *testing.T) {
	if os.Getenv("EW_FEC_EVAL") == "" {
		t.Skip("EW_FEC_EVAL=1")
	}
	file, err := os.Create(os.Getenv("EW_FEC_RESULTS"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	enc := json.NewEncoder(file)
	for _, profile := range testkit.LossProfiles() {
		for _, rate := range []int{100, 2000} {
			for _, size := range []int{256, 1100} {
				for _, budget := range []struct {
					l float64
					t int
				}{{.01, 150}, {.001, 300}, {.01, 500}} {
					for _, name := range []string{"xor", "cauchy", "cauchy-adaptive", "rlc"} {
						if budget.t == 500 && profile.RTT != 600*time.Millisecond {
							continue
						}
						n := 2000
						k, m, w := 20, 12, 32
						if name == "xor" {
							k, m = 3, 1
						}
						if name == "cauchy" {
							k = min(32, max(2, budget.t*rate/1000/2))
							m = (k*3 + 4) / 5
						}
						if name == "cauchy-adaptive" {
							ctl := newLossyControl(FlowOpen{LossPPM: uint32(budget.l * 1e6), LatMs: uint32(budget.t), OvhPPM: 1000000})
							ctl.p = profile.Loss
							ctl.burst = profile.MeanBurst
							ctl.interval = time.Second / time.Duration(rate)
							k, m, _ = ctl.chooseMDS(size)
							if k == 0 {
								t.Fatal("no code")
							}
						}
						if name != "rlc" {
							n = ((n + k - 1) / k) * k
						}
						loss, _ := testkit.NewLossModel(profile.Loss, profile.MeanBurst, 42)
						rng := rand.New(rand.NewSource(7))
						src := make([][]byte, n)
						for i := range src {
							src[i] = make([]byte, size+2)
							rng.Read(src[i])
							src[i][0], src[i][1] = byte(size>>8), byte(size)
						}
						at := make([]float64, n)
						for i := range at {
							at[i] = -1
						}
						var encode, decode time.Duration
						parityBytes := 0
						// Event times are seconds relative to first source send; capacity is infinite.
						type event struct {
							at            float64
							id, start, ln int
							seed          uint16
							repair        bool
							body          []byte
						}
						var events []event
						arrival := func(send float64) float64 {
							return send + profile.RTT.Seconds()/2 + (rng.Float64()*2-1)*profile.Jitter.Seconds()
						}
						if name == "rlc" {
							for i := 0; i < n; i++ {
								send := float64(i) / float64(rate)
								if !loss.Drop() {
									events = append(events, event{at: arrival(send), id: i, body: src[i]})
								}
								if i%2 == 1 {
									start := max(0, i-w+1)
									begin := time.Now()
									p := rlcRepair(src[start:i+1], uint16(i))
									encode += time.Since(begin)
									parityBytes += len(p)
									if !loss.Drop() {
										events = append(events, event{at: arrival(send), start: start, ln: i - start + 1, seed: uint16(i), repair: true, body: p})
									}
								}
							}
							sort.Slice(events, func(i, j int) bool { return events[i].at < events[j].at })
							d := newRLCDecoder(64)
							for _, e := range events {
								begin := time.Now()
								if e.repair {
									if err := d.repair(uint32(e.start), e.ln, e.seed, e.body); err != nil {
										t.Fatal(err)
									}
								} else {
									d.source(uint32(e.id), e.body)
								}
								decode += time.Since(begin)
								for id := range d.known {
									if at[id] < 0 {
										at[id] = e.at
									}
								}
							}
						} else {
							var c Coder = xorCoder{}
							if name == "cauchy" || name == "cauchy-adaptive" {
								c, _ = newCauchy(k, m)
							}
							for start := 0; start < n; start += k {
								if start+k > n {
									for i := start; i < n; i++ {
										if !loss.Drop() {
											at[i] = arrival(float64(i) / float64(rate))
										}
									}
									break
								}
								data := src[start : start+k]
								begin := time.Now()
								p, err := c.Encode(data)
								encode += time.Since(begin)
								if err != nil {
									t.Fatal(err)
								}
								received := make([][]byte, k)
								par := make([][]byte, m)
								var es []event
								for i := 0; i < k; i++ {
									if !loss.Drop() {
										es = append(es, event{at: arrival(float64(start+i) / float64(rate)), id: i, body: data[i]})
									}
								}
								for i, b := range p {
									parityBytes += len(b)
									if !loss.Drop() {
										es = append(es, event{at: arrival(float64(start+k-1) / float64(rate)), id: i, repair: true, body: b})
									}
								}
								sort.Slice(es, func(i, j int) bool { return es[i].at < es[j].at })
								for _, e := range es {
									if e.repair {
										par[e.id] = e.body
									} else {
										received[e.id] = e.body
										at[start+e.id] = e.at
									}
									begin = time.Now()
									err := c.Reconstruct(received, par)
									decode += time.Since(begin)
									if err == nil {
										for i, d := range received {
											if d != nil && at[start+i] < 0 {
												at[start+i] = e.at
											}
										}
									}
								}
							}
						}
						var lat []float64
						for i, a := range at {
							if a < 0 {
								continue
							}
							added := (a - float64(i)/float64(rate) - profile.RTT.Seconds()/2) * 1000
							if added <= float64(budget.t) {
								lat = append(lat, added)
							}
						}
						sort.Float64s(lat)
						p50, p99 := 0.0, 0.0
						if len(lat) > 0 {
							p50 = lat[len(lat)/2]
							p99 = lat[(len(lat)-1)*99/100]
						}
						r := fecMeasurement{Profile: profile.Name, Coder: name, Rate: rate, Size: size, K: k, M: m, Window: w, Tms: budget.t, L: budget.l, Sent: n, Delivered: len(lat), Residual: 1 - float64(len(lat))/float64(n), Overhead: float64(parityBytes) / float64(n*size), P50ms: p50, P99ms: p99, EncodeNS: float64(encode.Nanoseconds()) / float64(n), DecodeNS: float64(decode.Nanoseconds()) / float64(n)}
						if err := enc.Encode(r); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
		}
	}
	fmt.Fprintln(os.Stdout, "FEC_EVAL completed")
}
