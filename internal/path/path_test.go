package path

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	grant "github.com/AdmrlOS/edgewire/internal/transportcfg"
)

func TestKindStrings(t *testing.T) {
	want := map[Kind]string{Direct: "direct", RelayUDP: "relay_udp", RelayTLS: "relay_tls", NATS: "nats", 99: "unknown"}
	for k, s := range want {
		if k.String() != s {
			t.Errorf("%d: %q", k, k.String())
		}
	}
	if Direct.Relayed() || !RelayUDP.Relayed() || !RelayTLS.Relayed() || !NATS.Relayed() {
		t.Fatal("Relayed")
	}
}

func TestInterfaceFilter(t *testing.T) {
	for _, n := range []string{"docker0", "veth1234", "br-abcd", "cni0", "flannel.1", "wg0", "tailscale0"} {
		if DefaultInterfaceFilter(n) {
			t.Errorf("%s kept", n)
		}
	}
	for _, n := range []string{"eth0", "en0", "wlan0", "lo"} {
		if !DefaultInterfaceFilter(n) {
			t.Errorf("%s dropped", n)
		}
	}
}

func TestMeterCountsPerKind(t *testing.T) {
	a, b := natsPair(t)
	ma, mb := NewMeter(a), NewMeter(b)
	ma.WriteTo(make([]byte, 100), nil)
	mb.SetReadDeadline(time.Now().Add(time.Second))
	mb.ReadFrom(make([]byte, 200))
	if ma.Bytes(Direct, true) != 100 || mb.Bytes(Direct, false) != 100 || ma.Bytes(NATS, true) != 0 {
		t.Fatalf("tx=%d rx=%d", ma.Bytes(Direct, true), mb.Bytes(Direct, false))
	}
}

func TestRateBlocksWrites(t *testing.T) {
	a, _ := natsPair(t)
	if NewRate(a, 0) != PathConn(a) {
		t.Fatal("mbps=0 must not wrap")
	}
	r := NewRate(a, 1) // 1 Mbps = 125 kB/s, burst 16 KiB
	pkt := make([]byte, 1200)
	start := time.Now()
	var sent int
	for sent < 60_000 { // 60 kB: ~16 kB burst free, rest at 125 kB/s => >= ~0.3 s
		if _, err := r.WriteTo(pkt, nil); err != nil {
			t.Fatal(err)
		}
		sent += len(pkt)
	}
	el := time.Since(start)
	if el < 250*time.Millisecond {
		t.Fatalf("%d bytes at 1 Mbps took only %v: not limited", sent, el)
	}
	if el > 3*time.Second {
		t.Fatalf("limiter far too slow: %v", el)
	}
	r.Close()
	if _, err := r.WriteTo(pkt, nil); err == nil {
		t.Fatal("write after close")
	}
}

func TestRateCloseUnblocksWriter(t *testing.T) {
	a, _ := natsPair(t)
	r := NewRate(a, 1).(*RateConn)
	r.tokens = -1e6 // deep debt: the writer must wait seconds
	done := make(chan error, 1)
	go func() { _, err := r.WriteTo(make([]byte, 1200), nil); done <- err }()
	time.Sleep(20 * time.Millisecond)
	r.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked writer not released")
	}
}

func TestICEOptionsAndPathDetection(t *testing.T) {
	p, err := NewICE(ICEConfig{
		Servers:    []grant.ICEServer{{URLs: []string{"stun:127.0.0.1:1", "turn:127.0.0.1:2"}, Username: "u", Credential: "c"}},
		AllowRelay: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.Path().Kind != Direct {
		t.Fatal("initial kind")
	}
	if _, err := NewICE(ICEConfig{Servers: []grant.ICEServer{{URLs: []string{"bogus:x"}}}}); err == nil {
		t.Fatal("bad url accepted")
	}
	p.Close()
	p.Close() // idempotent
	if _, _, err := p.ReadFrom(make([]byte, 1)); err == nil {
		t.Fatal("read on closed ice")
	}
}

func TestICEReadDeadlineBeforeConnect(t *testing.T) {
	p, err := NewICE(ICEConfig{IncludeLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
	if _, _, err := p.ReadFrom(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if n, err := p.WriteTo([]byte("x"), nil); err != nil || n != 1 {
		t.Fatalf("pre-connect write must be dropped silently: %d %v", n, err)
	}
	if err := p.Wait(context.Background(), 50*time.Millisecond); err == nil {
		t.Fatal("Wait succeeded without peer")
	}
}

func TestICEPacketsAndPathEvent(t *testing.T) {
	cli, dev := icePair(t)
	if _, err := cli.WriteTo([]byte("ping"), nil); err != nil {
		t.Fatal(err)
	}
	dev.SetReadDeadline(time.Now().Add(3 * time.Second))
	b := make([]byte, 16)
	n, _, err := dev.ReadFrom(b)
	if err != nil || string(b[:n]) != "ping" {
		t.Fatalf("%q %v", b[:n], err)
	}
	if k := cli.Path().Kind; k != Direct {
		t.Fatalf("loopback path kind %v", k)
	}
	if cli.Path().LocalType != "host" || cli.Path().RemoteType != "host" {
		t.Fatalf("%+v", cli.Path())
	}
	seen := false
	deadline := time.After(time.Second)
	for !seen {
		select {
		case event := <-cli.Events():
			seen = event.Type == EventPathChanged
		case <-deadline:
			t.Fatal("no PathChanged event")
		}
	}
}

// L16: ingress is limited too; packets beyond the budget are dropped, not queued.
func TestRateLimitsIngress(t *testing.T) {
	a, b := natsPair(t)
	r := NewRate(a, 1).(*RateConn) // 125 kB/s, burst 16 KiB
	pkt := make([]byte, 1200)
	const sent = 100
	for i := 0; i < sent; i++ {
		if _, err := b.WriteTo(pkt, nil); err != nil {
			t.Fatal(err)
		}
	}
	got := 0
	buf := make([]byte, 2048)
	for {
		r.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, _, err := r.ReadFrom(buf)
		if err != nil {
			break
		}
		got += n
	}
	// Burst of 16 KiB plus whatever refilled during the burst of sends.
	if got > 16*1024+20_000 {
		t.Fatalf("read %d bytes of a %d byte instant burst through a 1 Mbps limit", got, sent*len(pkt))
	}
	if got < 8*1024 {
		t.Fatalf("read only %d bytes: burst allowance missing", got)
	}
	if r.IngressDropped() == 0 {
		t.Fatal("no drops counted")
	}
	// An unlimited conn passes everything.
	if NewRate(a, 0) != PathConn(a) {
		t.Fatal("mbps=0 must not wrap")
	}
}

// Paced traffic within the rate is not dropped.
func TestRateIngressAllowsConformingTraffic(t *testing.T) {
	a, b := natsPair(t)
	r := NewRate(a, 8).(*RateConn) // 1 MB/s
	pkt := make([]byte, 1000)
	go func() {
		for i := 0; i < 50; i++ { // 100 kB/s
			b.WriteTo(pkt, nil)
			time.Sleep(10 * time.Millisecond)
		}
	}()
	buf := make([]byte, 2048)
	for i := 0; i < 50; i++ {
		r.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := r.ReadFrom(buf); err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
	}
	if r.IngressDropped() != 0 {
		t.Fatalf("%d conforming packets dropped", r.IngressDropped())
	}
}
