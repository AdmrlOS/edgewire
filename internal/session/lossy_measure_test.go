package session

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

type lossyMeasurePath struct {
	path.PathConn
	mu    sync.Mutex
	rng   *rand.Rand
	loss  int
	burst bool
	seq   int
	on    atomic.Bool
}

func (p *lossyMeasurePath) WriteTo(b []byte, a net.Addr) (int, error) {
	if p.on.Load() {
		p.mu.Lock()
		p.seq++
		drop := p.rng.Intn(100) < p.loss
		if p.burst {
			drop = p.seq%100 < 5
		}
		p.mu.Unlock()
		if drop {
			return len(b), nil
		}
	}
	return p.PathConn.WriteTo(b, a)
}

func TestLossyMeasurements(t *testing.T) {
	if os.Getenv("EW_MEASURE_LOSSY") == "" {
		t.Skip("EW_MEASURE_LOSSY=1")
	}
	profiles := testkit.LossProfiles()
	if os.Getenv("EW_FEC_FINISH") != "" {
		profiles = nil
		for _, rtt := range []int{40, 150, 300} {
			for _, b := range []float64{1, 3, 5} {
				profiles = append(profiles, testkit.LossProfile{Name: fmt.Sprintf("finish-b%.0f-rtt%d", b, rtt), Loss: .18, MeanBurst: b, RTT: time.Duration(rtt) * time.Millisecond, Jitter: 5 * time.Millisecond})
			}
		}
	}
	for _, rate := range []int{100, 2000} {
		for _, size := range []int{256, 1100} {
			for _, profile := range profiles {
				loss := int(profile.Loss * 100)
				if profile.MeanBurst > 1 {
					loss = -loss
				}
				for _, budget := range []struct {
					l uint32
					t int
					o uint32
				}{{10000, 150, 1000000}, {1000, 300, 1000000}, {10000, 500, 1000000}} {
					if budget.t == 500 && profile.RTT != 600*time.Millisecond {
						continue
					}
					name := fmt.Sprintf("r%d/b%d/%s/L%dT%dO%d", rate, size, profile.Name, budget.l, budget.t, budget.o)
					t.Run(name, func(t *testing.T) {
						e := testkit.NewNetChangeProfile(t, profile)
						var lp *lossyMeasurePath
						p := mustPair(t, pairOpts{paths: func(tb testing.TB) (path.PathConn, path.PathConn) {
							a, err := e.Cli.ListenPacket("udp4", "10.0.0.2:30000")
							if err != nil {
								t.Fatal(err)
							}
							b, err := e.Dev.ListenPacket("udp4", "10.0.0.9:30000")
							if err != nil {
								t.Fatal(err)
							}
							lp = &lossyMeasurePath{PathConn: &measurePath{PacketConn: a, remote: b.LocalAddr(), events: make(chan path.Event)}, rng: rand.New(rand.NewSource(42)), loss: loss, burst: loss < 0}
							return lp, &measurePath{PacketConn: b, remote: a.LocalAddr(), events: make(chan path.Event)}
						}})
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
						defer cancel()
						accepted := make(chan Flow, 1)
						go func() {
							r, err := p.dev.AcceptFlow(ctx)
							if err == nil {
								f, err := r.Accept()
								if err == nil {
									accepted <- f
								}
							}
						}()
						f, err := p.cli.OpenFlow(ctx, "udp", WithLossyCoder(budget.l, time.Duration(budget.t)*time.Millisecond, budget.o, os.Getenv("EW_LOSSY_CODER")))
						if err != nil {
							t.Fatal(err)
						}
						defer f.Close()
						g := <-accepted
						model, _ := testkit.NewLossModel(profile.Loss, profile.MeanBurst, 42)
						e.SetLossModel(model)
						warmup := 0
						if os.Getenv("EW_LOSSY_WARMUP_SECONDS") != "" {
							if _, e := fmt.Sscan(os.Getenv("EW_LOSSY_WARMUP_SECONDS"), &warmup); e != nil || warmup < 0 {
								t.Fatal("invalid warmup")
							}
						}
						var mu sync.Mutex
						var lat []float64
						go func() {
							for {
								b, err := g.Recv(ctx)
								if err != nil {
									return
								}
								if len(b) < 12 {
									continue
								}
								if int(binary.BigEndian.Uint32(b)) < warmup*rate {
									continue
								}
								dt := time.Since(time.Unix(0, int64(binary.BigEndian.Uint64(b[4:])))).Seconds() * 1000
								mu.Lock()
								lat = append(lat, dt)
								mu.Unlock()
							}
						}()
						seconds := 2
						if v := os.Getenv("EW_LOSSY_SECONDS"); v != "" {
							if _, err := fmt.Sscan(v, &seconds); err != nil || seconds < 1 {
								t.Fatal("invalid EW_LOSSY_SECONDS")
							}
						}
						n := rate * seconds
						var warmParity uint64
						start := time.Now()
						for i := 0; i < n+warmup*rate; i++ {
							if i == warmup*rate {
								warmParity = p.cli.fecParity.Load()
							}
							time.Sleep(time.Until(start.Add(time.Duration(i) * time.Second / time.Duration(rate))))
							if i%rate == 0 {
								tx := f.(*flow).tx
								tx.mu.Lock()
								t.Logf("FEC_TIME source=%d k=%d m=%d p=%.4f burst=%.3f off=%v reports=%d last=%+v bandwidth_denied=%d overhead_denied=%d", i, tx.k, tx.coder.Parity(), tx.control.p, tx.control.burst, tx.control.off, tx.control.feedbackReports, tx.control.lastFeedback, tx.control.parityDeniedBandwidth, tx.control.parityDeniedOverhead)
								tx.mu.Unlock()
							}
							b := make([]byte, size)
							binary.BigEndian.PutUint32(b, uint32(i))
							binary.BigEndian.PutUint64(b[4:], uint64(time.Now().UnixNano()))
							if err = f.Send(b); err != nil {
								t.Fatal(err)
							}
						}
						time.Sleep(time.Duration(budget.t)*time.Millisecond + 300*time.Millisecond)
						mu.Lock()
						defer mu.Unlock()
						sort.Float64s(lat)
						p50, p99 := 0.0, 0.0
						if len(lat) > 0 {
							p50 = lat[len(lat)/2] - float64(profile.RTT.Milliseconds())/2
							p99 = lat[(len(lat)-1)*99/100] - float64(profile.RTT.Milliseconds())/2
						}
						st := p.cli.q.ConnectionStats()
						snapshot := p.cli.Stats()
						t.Logf("FEC_TRANSPORT bandwidth=%d pacing=%d expired=%d", snapshot.BandwidthEstimate, snapshot.PacingRate, st.DatagramsExpired)
						tx := f.(*flow).tx
						tx.mu.Lock()
						parity := p.cli.fecParity.Load() - warmParity
						t.Logf("FEC_CONTROL k=%d m=%d p=%.4f burst=%.3f bandwidth_denied=%d overhead_denied=%d transport_expired=%d", tx.k, tx.coder.Parity(), tx.control.p, tx.control.burst, tx.control.parityDeniedBandwidth, tx.control.parityDeniedOverhead, st.DatagramsExpired)
						tx.mu.Unlock()
						t.Logf("LOSSY %s sent=%d delivered=%d residual=%.6f parity=%d overhead=%.6f added_p50_ms=%.3f added_p99_ms=%.3f elapsed_s=%.3f quic_lost=%d", name, n, len(lat), 1-float64(len(lat))/float64(n), parity, float64(parity)*float64(size+2)/float64(n*size), p50, p99, time.Since(start).Seconds(), st.PacketsLost)
					})
				}
			}
		}
	}
}
