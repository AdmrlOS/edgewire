package session

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

type measurePath struct {
	net.PacketConn
	remote net.Addr
	events chan path.Event
}

func (m *measurePath) WriteTo(b []byte, _ net.Addr) (int, error) {
	return m.PacketConn.WriteTo(b, m.remote)
}
func (m *measurePath) Path() path.Info           { return path.Info{Kind: path.Direct} }
func (m *measurePath) Events() <-chan path.Event { return m.events }

func TestDeadlineMeasurements(t *testing.T) {
	if os.Getenv("EW_MEASURE_DEADLINE") == "" {
		t.Skip("EW_MEASURE_DEADLINE=1")
	}
	for _, tr := range []string{"stream", "datagram"} {
		for _, rate := range []int{100, 2000} {
			for _, dm := range []int{50, 150, 500} {
				for _, loss := range []int{0, 1, 5, 10} {
					t.Run(fmt.Sprintf("%s/%d/%d/%d", tr, rate, dm, loss), func(t *testing.T) {
						oneWay := 20 * time.Millisecond
						if os.Getenv("EW_MEASURE_LOW_RTT") != "" {
							oneWay = time.Millisecond
						}
						e := testkit.NewNetChangeDelay(t, oneWay)
						p := mustPair(t, pairOpts{paths: func(tb testing.TB) (path.PathConn, path.PathConn) {
							a, err := e.Cli.ListenPacket("udp4", "10.0.0.2:30000")
							if err != nil {
								t.Fatal(err)
							}
							b, err := e.Dev.ListenPacket("udp4", "10.0.0.9:30000")
							if err != nil {
								t.Fatal(err)
							}
							return &measurePath{PacketConn: a, remote: b.LocalAddr(), events: make(chan path.Event)}, &measurePath{PacketConn: b, remote: a.LocalAddr(), events: make(chan path.Event)}
						}})
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
						defer cancel()
						accepted := make(chan Flow, 1)
						go func() {
							r, err := p.dev.AcceptFlow(ctx)
							if err != nil {
								return
							}
							f, err := r.Accept()
							if err == nil {
								accepted <- f
							}
						}()
						f, err := p.cli.OpenFlow(ctx, "udp", WithDeadline(time.Duration(dm)*time.Millisecond, tr, 4096))
						if err != nil {
							t.Fatal(err)
						}
						defer f.Close()
						g := <-accepted
						e.SetLoss(float64(loss))
						var mu sync.Mutex
						var lat []time.Duration
						seen := map[uint32]bool{}
						go func() {
							for {
								b, err := g.Recv(ctx)
								if err != nil {
									return
								}
								if len(b) < 12 {
									continue
								}
								id := binary.BigEndian.Uint32(b)
								dt := time.Since(time.Unix(0, int64(binary.BigEndian.Uint64(b[4:]))))
								mu.Lock()
								if seen[id] {
									t.Error("duplicate")
								}
								seen[id] = true
								lat = append(lat, dt)
								mu.Unlock()
							}
						}()
						n := rate * 2
						start := time.Now()
						for i := 0; i < n; i++ {
							due := start.Add(time.Duration(i) * time.Second / time.Duration(rate))
							time.Sleep(time.Until(due))
							b := make([]byte, 256)
							binary.BigEndian.PutUint32(b, uint32(i))
							binary.BigEndian.PutUint64(b[4:], uint64(time.Now().UnixNano()))
							if err := f.Send(b); err != nil {
								t.Fatal(err)
							}
						}
						time.Sleep(time.Duration(dm)*time.Millisecond + 200*time.Millisecond)
						mu.Lock()
						defer mu.Unlock()
						sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
						var p50, p99 time.Duration
						if len(lat) > 0 {
							p50 = lat[len(lat)/2]
							p99 = lat[(len(lat)-1)*99/100]
						}
						stats := p.cli.q.ConnectionStats()
						t.Logf("QUIC srtt_ms=%.3f packets_sent=%d packets_lost=%d bytes_sent=%d bytes_lost=%d elapsed_s=%.3f", float64(stats.SmoothedRTT)/float64(time.Millisecond), stats.PacketsSent, stats.PacketsLost, stats.BytesSent, stats.BytesLost, time.Since(start).Seconds())
						t.Logf("MEASURE %s %d %d %d sent=%d delivered=%d ratio=%.4f p50_ms=%.3f p99_ms=%.3f", tr, rate, dm, loss, n, len(lat), float64(len(lat))/float64(n), float64(p50)/float64(time.Millisecond), float64(p99)/float64(time.Millisecond))
					})
				}
			}
		}
	}
}
