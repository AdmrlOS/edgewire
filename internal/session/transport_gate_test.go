package session

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

// This harness uses the production session and real QUIC over seeded vnet;
// it is not a symbol-erasure simulation or an ICE/TURN acceptance test.
func TestTransportGate(t *testing.T) {
	if os.Getenv("EW_TRANSPORT_GATE") == "" {
		t.Skip("EW_TRANSPORT_GATE=1")
	}
	duration := 2 * time.Second
	if s := os.Getenv("EW_GATE_SECONDS"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		duration = time.Duration(n) * time.Second
	}
	seeds := []int64{42}
	if os.Getenv("EW_GATE_LONG") != "" {
		seeds = []int64{42, 43, 44}
	}
	for _, seed := range seeds {
		for _, rtt := range []int{150, 300, 600} {
			for _, burst := range []float64{1, 3} {
				for _, class := range []string{"lossy", "deadline", "reliable"} {
					name := fmt.Sprintf("%s/rtt%d/burst%.0f/seed%d", class, rtt, burst, seed)
					t.Run(name, func(t *testing.T) { runTransportGate(t, class, rtt, burst, seed, duration, 0, false) })
				}
			}
		}
	}
}

func cappedDeliveryError(sent, delivered, late int, bulk bool, bulkBytes int64) error {
	if late != 0 {
		return fmt.Errorf("capped Deadline delivered %d messages after D+oneway+10ms", late)
	}
	if !bulk && delivered != sent {
		return fmt.Errorf("capped source-only delivery: got %d, want %d", delivered, sent)
	}
	if bulk && (delivered < sent/3 || bulkBytes == 0) {
		return fmt.Errorf("capped coexistence made insufficient progress: delivered %d/%d, bulk %d", delivered, sent, bulkBytes)
	}
	return nil
}

func TestTransportCappedGate(t *testing.T) {
	if os.Getenv("EW_TRANSPORT_GATE") == "" {
		t.Skip("EW_TRANSPORT_GATE=1")
	}
	for _, bulk := range []bool{false, true} {
		for _, d := range []int{50, 150, 500} {
			t.Run(fmt.Sprintf("D%d/bulk%v", d, bulk), func(t *testing.T) {
				if os.Getenv("EW_GATE_WALL") != "" {
					runTransportGate(t, "deadline", 40, 1, 42, 5*time.Second, d, bulk)
				} else {
					synctest.Test(t, func(t *testing.T) { runTransportGate(t, "deadline", 40, 1, 42, 5*time.Second, d, bulk) })
				}
			})
		}
	}
}

func runTransportGate(t *testing.T, class string, rtt int, burst float64, seed int64, duration time.Duration, deadline int, bulk bool) {
	profile := testkit.LossProfile{Loss: .18, MeanBurst: burst, RTT: time.Duration(rtt) * time.Millisecond, Jitter: 5 * time.Millisecond}
	if deadline > 0 {
		profile.Loss = 0
	}
	var env *testkit.NetChange
	if deadline == 0 || os.Getenv("EW_GATE_WALL") != "" {
		env = testkit.NewNetChangeProfile(t, profile)
	}
	var traceMu sync.Mutex
	traceRows := map[uint32]map[string][]int64{}
	trace := func(stage string, body []byte, at time.Time) {
		if len(body) < 12 {
			return
		}
		id := binary.BigEndian.Uint32(body)
		traceMu.Lock()
		defer traceMu.Unlock()
		if traceRows[id] == nil {
			traceRows[id] = map[string][]int64{}
		}
		traceRows[id][stage] = append(traceRows[id][stage], at.UnixNano()-int64(binary.BigEndian.Uint64(body[4:])))
	}
	var fifo *evalBottleneck
	p := mustPair(t, pairOpts{cliMod: func(c *Config) { c.deadlineTrace = trace }, devMod: func(c *Config) { c.deadlineTrace = trace }, paths: func(tb testing.TB) (path.PathConn, path.PathConn) {
		if deadline > 0 && os.Getenv("EW_GATE_WALL") == "" {
			a, b := testkit.MemPair(tb)
			fifo = newEvalBottleneck(newEvalDelay(a))
			return fifo, newEvalDelay(b)
		}
		a, err := env.Cli.ListenPacket("udp4", "10.0.0.2:30000")
		if err != nil {
			t.Fatal(err)
		}
		b, err := env.Dev.ListenPacket("udp4", "10.0.0.9:30000")
		if err != nil {
			t.Fatal(err)
		}
		var cp path.PathConn = &measurePath{PacketConn: a, remote: b.LocalAddr(), events: make(chan path.Event)}
		if deadline > 0 {
			fifo = newEvalBottleneck(cp)
			cp = fifo
		}
		return cp, &measurePath{PacketConn: b, remote: a.LocalAddr(), events: make(chan path.Event)}
	}})
	ctx, cancel := context.WithTimeout(context.Background(), duration+30*time.Second)
	defer cancel()
	var mu sync.Mutex
	var lat []float64
	var received int64
	var appLate int
	var wg sync.WaitGroup
	var send func([]byte) error
	if class == "reliable" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, _, err := p.dev.AcceptStream(ctx)
			if err != nil {
				return
			}
			defer s.Close()
			go func() { <-ctx.Done(); s.Close() }()
			buf := make([]byte, 256)
			for {
				_, err := io.ReadFull(s, buf)
				if err != nil {
					return
				}
				mu.Lock()
				received += 256
				mu.Unlock()
			}
		}()
		s, err := p.cli.OpenStream(ctx, "echo")
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		_ = s.SetWriteDeadline(time.Now().Add(duration + 10*time.Second))
		send = func(b []byte) error { _, err := s.Write(b); return err }
	} else {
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
		var option FlowOption = WithLossy(1000, 300*time.Millisecond, 1000000)
		if class == "deadline" {
			if deadline == 0 {
				deadline = 500
			}
			option = WithDeadline(time.Duration(deadline)*time.Millisecond, "datagram", 4096)
		}
		priority := Normal
		if os.Getenv("EW_GATE_PRIORITY") == "high" {
			priority = High
		}
		f, err := p.cli.OpenFlow(ctx, "udp", option, WithPriority(priority))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		var g Flow
		select {
		case g = <-accepted:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		defer g.Close()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				b, err := g.Recv(ctx)
				if err != nil {
					return
				}
				if len(b) < 12 {
					continue
				}
				ms := float64(time.Since(time.Unix(0, int64(binary.BigEndian.Uint64(b[4:]))))) / float64(time.Millisecond)
				trace("app", b, time.Now())
				appMS := ms
				if class == "deadline" {
					traceMu.Lock()
					if times := traceRows[binary.BigEndian.Uint32(b)]["receive"]; len(times) > 0 {
						ms = float64(times[0]) / float64(time.Millisecond)
					}
					traceMu.Unlock()
				}
				if appMS > float64(deadline+rtt/2+10) {
					mu.Lock()
					appLate++
					mu.Unlock()
				}
				if ms > float64(deadline+rtt/2+10) || appMS > float64(deadline+rtt/2+10) {
					traceMu.Lock()
					encoded, _ := json.Marshal(traceRows[binary.BigEndian.Uint32(b)])
					traceMu.Unlock()
					t.Logf("LATE id=%d timestamps_ns=%s", binary.BigEndian.Uint32(b), encoded)
				}
				mu.Lock()
				received += int64(len(b))
				lat = append(lat, ms)
				mu.Unlock()
			}
		}()
		send = f.Send
	}
	var bulkBytes interface{ Load() int64 }
	if bulk {
		bulkBytes = evalBulk(p, ctx.Done())
	}
	model, _ := testkit.NewLossModel(profile.Loss, burst, seed)
	if env != nil {
		env.SetLossModel(model)
	}
	start := time.Now()
	sent := 0
	var sendErr error
	for i := 0; time.Since(start) < duration; i++ {
		if class != "reliable" {
			time.Sleep(time.Until(start.Add(time.Duration(i) * time.Second / 2000)))
		}
		b := make([]byte, 256)
		binary.BigEndian.PutUint32(b, uint32(i))
		binary.BigEndian.PutUint64(b[4:], uint64(time.Now().UnixNano()))
		if err := send(b); err != nil {
			sendErr = err
			break
		}
		sent++
	}
	submission := time.Since(start)
	time.Sleep(time.Second + time.Duration(rtt)*time.Millisecond)
	cancel()
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	sort.Float64s(lat)
	p50, p99 := 0.0, 0.0
	late := 0
	if len(lat) > 0 {
		p50 = lat[len(lat)/2]
		p99 = lat[(len(lat)-1)*99/100]
	}
	for _, v := range lat {
		if v > float64(deadline+rtt/2+10) {
			late++
		}
	}
	stats := p.cli.q.ConnectionStats()
	est := p.cli.cfg.estimate
	var bw int64
	var pace uint64
	if est != nil {
		bw, _ = est.AvailableBandwidth()
		pace = est.PacingRate()
	}
	clock := "wall-vnet"
	if deadline > 0 && os.Getenv("EW_GATE_WALL") == "" {
		clock = "virtual-serialization"
	}
	row := map[string]any{"clock": clock, "app_late_after_D_oneway_10ms": appLate, "cc": os.Getenv("EW_MEASURE_CC"), "class": class, "rtt_ms": rtt, "loss": profile.Loss, "mean_burst": burst, "seed": seed, "sent": sent, "received_bytes": received, "delivered": len(lat), "submission_s": submission.Seconds(), "goodput_mbps": float64(received) * 8 / submission.Seconds() / 1e6, "p50_ms": p50, "p99_ms": p99, "late_after_D_oneway_10ms": late, "quic_lost": stats.PacketsLost, "bytes_lost": stats.BytesLost, "quic_expired": stats.DatagramsExpired, "message_expired": p.cli.dlExpired.Load(), "expired_unsent": p.cli.dlExpiredUnsent.Load(), "unconfirmed": p.cli.dlUnconfirmed.Load(), "bandwidth_Bps": bw, "pacing_Bps": pace, "bulk": bulk, "D_ms": deadline}
	if sendErr != nil {
		row["send_error"] = sendErr.Error()
	}
	if bulkBytes != nil {
		row["bulk_bytes"] = bulkBytes.Load()
	}
	if fifo != nil {
		row["fifo_drops"] = fifo.drops.Load()
		row["fifo_max_ms"] = float64(fifo.maxWait.Load()) / 1e6
	}
	encoded, _ := json.Marshal(row)
	t.Logf("GATE %s", encoded)
	if fifo != nil {
		var progress int64
		if bulkBytes != nil {
			progress = bulkBytes.Load()
		}
		if err := cappedDeliveryError(sent, len(lat), late, bulk, progress); err != nil {
			t.Error(err)
		}
	}
	if profile.Loss > 0 && stats.PacketsSent > 50 && (stats.PacketsLost == 0 || stats.BytesLost == 0) {
		t.Fatal("injected loss missing from controller-independent stats")
	}
}
