package path

import (
	"context"
	"github.com/pion/ice/v4"
	"github.com/pion/transport/v5"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

type loopbackInventoryNet struct {
	transport.Net
	up bool
	ip string
}

func (n *loopbackInventoryNet) Interfaces() ([]*transport.Interface, error) {
	flags := net.FlagLoopback
	if n.up {
		flags |= net.FlagUp
	}
	i := transport.NewInterface(net.Interface{Name: "lo-test", Flags: flags})
	i.AddAddress(&net.IPAddr{IP: net.ParseIP(n.ip), Zone: "lo-test"})
	return []*transport.Interface{i}, nil
}

func TestLoopbackInventoryPolicyAndRemoval(t *testing.T) {
	n := &loopbackInventoryNet{up: true, ip: "127.0.0.1"}
	filter := func(string) bool { return true }
	if len(localAddrs(n, filter)) != 0 {
		t.Fatal("default must exclude loopback")
	}
	for _, ip := range []string{"127.0.0.1", "::1"} {
		n.ip = ip
		as := localAddrsWithLoopback(n, filter, true)
		if !slices.Equal(as, []netip.Addr{netip.MustParseAddr(ip)}) {
			t.Fatalf("inventory=%v", as)
		}
		if len(localAddrsWithLoopback(n, func(string) bool { return false }, true)) != 0 {
			t.Fatal("filter ignored")
		}
		c, err := ice.NewCandidateHost(&ice.CandidateHostConfig{Network: "udp", Address: ip, Port: 5000, Component: 1})
		if err != nil {
			t.Fatal(err)
		}
		p := &ICEPath{cfg: ICEConfig{Net: n, IncludeLoopback: true}, selLocal: c, selAddrs: as}
		if p.selectedBaseGone() {
			t.Fatal("configured base gone")
		}
		n.up = false
		if !p.selectedBaseGone() {
			t.Fatal("DOWN loopback still present")
		}
		p.selLocal = nil
		if !p.selectedBaseGone() {
			t.Fatal("mid-restart lost baseline ignored")
		}
		n.up = true
		if p.selectedBaseGone() {
			t.Fatal("restored baseline absent")
		}
	}
	for _, ip := range []string{"0.0.0.0", "::", "224.0.0.1", "ff02::1", "169.254.1.2", "fe80::1"} {
		n.ip = ip
		if len(localAddrsWithLoopback(n, filter, true)) != 0 {
			t.Fatalf("unusable %s admitted", ip)
		}
	}
	n.ip = "127.0.0.1"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := watchFrom(ctx, n, filter, time.Millisecond, addrSignatureWithLoopback(n, filter, true), true)
	select {
	case <-ch:
		t.Fatal("event without inventory change")
	case <-time.After(10 * time.Millisecond):
	}
	// Stop polling before mutating the fixture: no data race on test state.
	cancel()
	for range ch {
	}
	n.up = false
	if addrSignatureWithLoopback(n, filter, true) == "127.0.0.1" {
		t.Fatal("DOWN state lost from watcher signature")
	}
}

func TestLoopbackSelectedBaseNormalization(t *testing.T) {
	for _, tc := range []struct{ base, local string }{{"::ffff:127.0.0.1", "127.0.0.1"}, {"::1%lo-test", "::1"}, {"0.0.0.0", "127.0.0.1"}, {"::", "::1"}} {
		t.Run(tc.base, func(t *testing.T) {
			n := &loopbackInventoryNet{up: true, ip: tc.local}
			c, err := ice.NewCandidateHost(&ice.CandidateHostConfig{Network: "udp", Address: tc.base, Port: 5000, Component: 1})
			if err != nil {
				t.Fatal(err)
			}
			p := &ICEPath{cfg: ICEConfig{Net: n, IncludeLoopback: true}, selLocal: c, selAddrs: []netip.Addr{netip.MustParseAddr(tc.local)}}
			if p.selectedBaseGone() {
				t.Fatal("configured normalized/wildcard base gone")
			}
			n.up = false
			if !p.selectedBaseGone() {
				t.Fatal("normalized/wildcard base removal ignored")
			}
		})
	}
}
