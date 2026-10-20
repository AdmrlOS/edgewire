package path

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/pion/ice/v4"
)

// Discover configured, UP native loopbacks independently of transport.Interface.
func nativeLoopbacks(t *testing.T) map[string]bool {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback == 0 {
			continue
		}
		as, err := i.Addrs()
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range as {
			p, err := netip.ParsePrefix(a.String())
			if err != nil {
				t.Fatal(err)
			}
			if p.Addr().IsLoopback() {
				out[p.Addr().Unmap().String()] = true
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("host has no configured UP loopback")
	}
	return out
}

func TestNativeSelectedLoopbackStillPresent(t *testing.T) {
	for ip := range nativeLoopbacks(t) {
		t.Run(ip, func(t *testing.T) {
			c, err := ice.NewCandidateHost(&ice.CandidateHostConfig{Network: "udp", Address: ip, Port: 5000, Component: 1})
			if err != nil {
				t.Fatal(err)
			}
			p := &ICEPath{cfg: ICEConfig{IncludeLoopback: true}, selLocal: c}
			if p.selectedBaseGone() {
				t.Fatalf("configured native selected loopback %s falsely reported gone", ip)
			}
			p.cfg.InterfaceFilter = func(string) bool { return false }
			if !p.selectedBaseGone() {
				t.Fatal("interface filter must still exclude selected base")
			}
			p.cfg.InterfaceFilter = nil
			p.cfg.IncludeLoopback = false
			if !p.selectedBaseGone() {
				t.Fatal("default policy must still exclude loopback")
			}
		})
	}
	for _, a := range localAddrs(nil, func(string) bool { return true }) {
		if a.IsLoopback() {
			t.Fatalf("default inventory includes loopback %s", a)
		}
	}
}

// Real Pion agents, native UDP sockets and payload; no synthetic inventory.
// Both families are forced separately so host candidate scheduling cannot hide a bug.
func TestNativeLoopbackNotificationKeepsICE(t *testing.T) {
	for ip := range nativeLoopbacks(t) {
		t.Run(ip, func(t *testing.T) {
			// Pion v4.4.7 rejects ::1 as IPv4-compatible in isSupportedIPv6Partial.
			// Native ::1 inventory/selected-base coverage remains mandatory above.
			if netip.MustParseAddr(ip).Is6() {
				t.Skip("pinned Pion does not gather ::1")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			ifs, err := net.Interfaces()
			if err != nil {
				t.Fatal(err)
			}
			names := []string{}
			for _, i := range ifs {
				if i.Flags&net.FlagLoopback != 0 {
					names = append(names, i.Name)
				}
			}
			callback := make(chan struct{}, 4)
			cfg := ICEConfig{IncludeLoopback: true, InterfaceFilter: func(n string) bool { return slices.Contains(names, n) }, RemoteAddrFilter: func(a net.IP) bool { return a.String() == ip }, OnNetChange: func() { callback <- struct{}{} }}
			dev, err := NewICE(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer dev.Close()
			cfg.Controlling = true
			cli, err := NewICE(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()
			cs, ds := signal.NewMemPair()
			dev.WaitGathered(ctx, GatherWait)
			if err := dev.Start(ctx, ds, nil); err != nil {
				t.Fatal(err)
			}
			info, err := dev.Local()
			if err != nil {
				t.Fatal(err)
			}
			if err := cli.Start(ctx, cs, &info); err != nil {
				t.Fatal(err)
			}
			for _, p := range []*ICEPath{cli, dev} {
				if err := p.Wait(ctx, 5*time.Second); err != nil {
					t.Fatal(err)
				}
				p.selMu.Lock()
				selected := p.selLocal
				p.selMu.Unlock()
				if selected == nil || selected.Address() != ip {
					t.Fatalf("selected=%v, want native %s", selected, ip)
				}
				if p.selectedBaseGone() {
					t.Fatalf("actual selected native base %s falsely reported gone", ip)
				}
				before := p.gen.Load()
				p.onNetChange()
				if p.gen.Load() != before {
					t.Fatal("spurious notification restarted working ICE")
				}
			}
			select {
			case <-callback:
				t.Fatal("spurious signalling reconnect")
			default:
			}
			// Real application bytes still cross the selected native socket after notification.
			if err := dev.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := cli.WriteTo([]byte("loopback-alive"), VirtualRemote()); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 64)
			n, _, err := dev.ReadFrom(buf)
			if err != nil {
				t.Fatal(err)
			}
			if string(buf[:n]) != "loopback-alive" {
				t.Fatalf("payload=%q", buf[:n])
			}
			t.Logf("native selected base %s remained configured; generation unchanged; payload received", ip)
		})
	}
}
