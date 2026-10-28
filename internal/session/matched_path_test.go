package session

// Diagnostic only: the same application runs over virtual FIFO or Linux UDP
// loopback with externally installed per-destination-port netem/TBF qdiscs.
// This does not claim to reproduce the ICE/perfharness boat application.
import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

type matchedUDP struct {
	*net.UDPConn
	remote *net.UDPAddr
	events chan path.Event
}

func (p *matchedUDP) WriteTo(b []byte, _ net.Addr) (int, error) {
	return p.UDPConn.WriteToUDP(b, p.remote)
}
func (p *matchedUDP) Path() path.Info           { return path.Info{Kind: path.Direct} }
func (p *matchedUDP) Events() <-chan path.Event { return p.events }

type matchedWire struct {
	path.PathConn
	tx, rx, packets atomic.Int64
}

func (p *matchedWire) WriteTo(b []byte, a net.Addr) (int, error) {
	n, e := p.PathConn.WriteTo(b, a)
	p.tx.Add(int64(n))
	p.packets.Add(1)
	return n, e
}
func (p *matchedWire) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, e := p.PathConn.ReadFrom(b)
	p.rx.Add(int64(n))
	return n, a, e
}

func TestMatchedPathDiagnostic(t *testing.T) {
	mode := os.Getenv("EW_MATCHED_PATH")
	if mode == "" {
		t.Skip("diagnostic: EW_MATCHED_PATH=virtual|kernel")
	}
	if mode != "virtual" && mode != "kernel" {
		t.Fatal(mode)
	}
	run := func(t *testing.T) { runMatchedPath(t, mode, os.Getenv("EW_MATCHED_MIX")) }
	if mode == "virtual" {
		synctest.Test(t, run)
	} else {
		run(t)
	}
}

func runMatchedPath(t *testing.T, mode, mix string) {
	if mix != "bulk" && mix != "commands" && mix != "full" {
		t.Fatal("EW_MATCHED_MIX=bulk|commands|full required")
	}
	var wires [2]*matchedWire
	var fifos [2]*cappedLink
	p := mustPair(t, pairOpts{
		cliMod: func(c *Config) { c.CongestionControl = "bbr" }, devMod: func(c *Config) { c.CongestionControl = "bbr" },
		paths: func(tb testing.TB) (path.PathConn, path.PathConn) {
			var ends [2]path.PathConn
			if mode == "virtual" {
				a, b := testkit.MemPair(tb)
				fifos[0] = &cappedLink{PathConn: a, rate: 12500000, delay: 115 * time.Millisecond, queue: 100 * time.Millisecond}
				fifos[1] = &cappedLink{PathConn: b, rate: 1875000, delay: 115 * time.Millisecond, queue: 100 * time.Millisecond}
				ends = [2]path.PathConn{fifos[0], fifos[1]}
			} else {
				for i := range 2 {
					c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43001 + i})
					if e != nil {
						t.Fatal(e)
					}
					tb.Cleanup(func() { c.Close() })
					ends[i] = &matchedUDP{UDPConn: c, remote: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43002 - i}, events: make(chan path.Event)}
				}
			}
			for i := range 2 {
				wires[i] = &matchedWire{PathConn: ends[i]}
			}
			return wires[0], wires[1]
		}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	var flows []Flow
	var streams []*Stream
	var down, up atomic.Int64
	var recv [3]atomic.Int64
	var sent [3]atomic.Int64
	var late [3]atomic.Int64
	var maxDelay [3]atomic.Int64
	// Client opens every flow; accepting device sends telemetry/video.
	openFlow := func(opt FlowOption) (Flow, Flow) {
		ch := make(chan Flow, 1)
		go func() {
			r, e := p.dev.AcceptFlow(ctx)
			if e != nil {
				return
			}
			f, e := r.Accept()
			if e == nil {
				ch <- f
			}
		}()
		f, e := p.cli.OpenFlow(ctx, "udp", opt)
		if e != nil {
			t.Fatal(e)
		}
		g := <-ch
		flows = append(flows, f, g)
		return f, g
	}
	var senders [3]Flow
	if mix != "bulk" {
		f, g := openFlow(WithDeadline(150*time.Millisecond, "datagram", 0))
		senders[0] = f
		receivers := []Flow{g}
		if mix == "full" {
			for _, d := range []time.Duration{150 * time.Millisecond, 300 * time.Millisecond} {
				f, g := openFlow(WithLossyUnordered(10000, d, 1000000, "cauchy"))
				senders[len(receivers)] = g
				receivers = append(receivers, f)
			}
		}
		for i, f := range receivers {
			wg.Go(func() {
				for {
					b, e := f.Recv(ctx)
					if e != nil {
						return
					}
					delay := time.Now().UnixNano() - int64(binary.BigEndian.Uint64(b))
					recv[i].Add(1)
					if delay > 215e6 {
						late[i].Add(1)
					}
					for {
						old := maxDelay[i].Load()
						if delay <= old || maxDelay[i].CompareAndSwap(old, delay) {
							break
						}
					}
				}
			})
		}
	}
	// Two client-opened streams, one per direction, explicit ACK barrier.
	for range 2 {
		ch := make(chan *Stream, 1)
		go func() {
			s, _, e := p.dev.AcceptStream(ctx)
			if e != nil {
				return
			}
			v := s.(*Stream)
			if e = v.Ack(); e == nil {
				ch <- v
			}
		}()
		a, e := p.cli.OpenStream(ctx, "echo")
		if e != nil {
			t.Fatal(e)
		}
		b := <-ch
		streams = append(streams, a.(*Stream), b)
	}
	start := time.Now().Add(time.Second)
	if os.Getenv("EW_MATCHED_IDLE") == "0" {
		start = time.Now()
	}
	stop := start.Add(45 * time.Second)
	for i, f := range senders {
		if f == nil {
			continue
		}
		wg.Go(func() {
			interval, size, burst := 20*time.Millisecond, 64, 1
			if i > 0 {
				interval = time.Second / 30
				size = 256
			}
			if i == 2 {
				size = 1100
				burst = 11
			}
			for at := start; at.Before(stop); at = at.Add(interval) {
				time.Sleep(max(0, time.Until(at)))
				if ctx.Err() != nil {
					return
				}
				for range burst {
					b := make([]byte, size)
					binary.BigEndian.PutUint64(b, uint64(time.Now().UnixNano()))
					sent[i].Add(1)
					_ = f.Send(b)
				}
			}
		})
	}
	// Writer/reader start from one common barrier; writes are identical 64KiB.
	for i := range 2 {
		a, b := streams[2*i], streams[2*i+1]
		count := &down
		if i == 1 {
			a, b = b, a
			count = &up
		}
		wg.Go(func() {
			time.Sleep(max(0, time.Until(start)))
			buf := make([]byte, 65536)
			for time.Now().Before(stop) && ctx.Err() == nil {
				if _, e := a.Write(buf); e != nil {
					return
				}
			}
		})
		wg.Go(func() {
			buf := make([]byte, 65536)
			for {
				n, e := b.Read(buf)
				count.Add(int64(n))
				if e != nil {
					return
				}
			}
		})
	}
	time.Sleep(max(0, time.Until(start.Add(15*time.Second))))
	d0, u0 := down.Load(), up.Load()
	var tx0, rx0 [2]int64
	for i, w := range wires {
		tx0[i] = w.tx.Load()
		rx0[i] = w.rx.Load()
	}
	begin := time.Now()
	for tick := 0; tick < 30; tick++ {
		time.Sleep(max(0, time.Until(begin.Add(time.Duration(tick+1)*time.Second))))
		for i, c := range []*Conn{p.cli, p.dev} {
			bw, base, _ := c.cfg.estimate.Capacity()
			s := c.q.ConnectionStats()
			t.Logf("MATCHED_SAMPLE endpoint=%d elapsed=%.6f bw=%d pacing=%d base_ns=%d srtt_ns=%d tx=%d rx=%d lost=%d", i, time.Since(begin).Seconds(), bw, c.cfg.estimate.PacingRate(), base, s.SmoothedRTT, wires[i].tx.Load()-tx0[i], wires[i].rx.Load()-rx0[i], s.PacketsLost)
		}
	}
	elapsed := time.Since(begin).Seconds()
	d, u := down.Load()-d0, up.Load()-u0
	result := map[string]any{"mode": mode, "mix": mix, "elapsed_s": elapsed, "down_bytes": d, "up_bytes": u, "down_mbps": float64(d) * 8 / elapsed / 1e6, "up_mbps": float64(u) * 8 / elapsed / 1e6}
	for i, w := range wires {
		result[fmt.Sprintf("endpoint%d", i)] = map[string]any{"tx_bytes": w.tx.Load() - tx0[i], "rx_bytes": w.rx.Load() - rx0[i], "packets_total": w.packets.Load()}
		if fifos[i] != nil {
			result[fmt.Sprintf("drops%d", i)] = fifos[i].drops.Load()
		}
	}
	for i := range 3 {
		result[fmt.Sprintf("flow%d", i)] = map[string]any{"offered": sent[i].Load(), "received_at_stop": recv[i].Load(), "over215ms": late[i].Load(), "max_delay_ns": maxDelay[i].Load()}
	}
	raw, _ := json.Marshal(result)
	t.Logf("MATCHED_RESULT %s", raw)
	cancel()
	for _, f := range flows {
		f.Close()
	}
	for _, s := range streams {
		_ = s.SetWriteDeadline(time.Now())
		s.qs.CancelWrite(0)
		s.Close()
	}
	p.cli.Close(OK, "")
	p.dev.Close(OK, "")
	wg.Wait()
	time.Sleep(time.Second)
	// Red-capable throughput assertion, not the complete boat SLA.
	if float64(d)*8/elapsed/1e6 < 65 {
		t.Errorf("device down below 65 Mbit/s")
	}
	if float64(u)*8/elapsed/1e6 < .65*(15-2.904-.06144) {
		t.Errorf("device up below full-mix spare floor")
	}
}
