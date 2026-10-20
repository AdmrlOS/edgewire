package path

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/pion/ice/v4"
)

// Read the real host, not a transport.Net fixture: NewInterface alone loses Addrs.
func TestNativeAddressInventory(t *testing.T) {
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	all, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	global := map[netip.Addr]bool{}
	for _, a := range all {
		p, err := netip.ParsePrefix(a.String())
		if err == nil {
			global[p.Addr().Unmap()] = true
		}
	}
	var want []netip.Addr
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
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
			ip := p.Addr().Unmap()
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			if !global[ip] {
				t.Fatalf("interface address %s missing from net.InterfaceAddrs", ip)
			}
			want = append(want, ip)
		}
	}
	if len(want) == 0 {
		t.Fatal("real host has no usable up-interface addresses")
	}
	got := localAddrs(nil, func(string) bool { return true })
	slices.SortFunc(want, func(a, b netip.Addr) int { return a.Compare(b) })
	slices.SortFunc(got, func(a, b netip.Addr) int { return a.Compare(b) })
	if !slices.Equal(got, want) {
		t.Fatalf("native inventory=%v, want %v", got, want)
	}
	t.Logf("native inventory: %v", got)
}

func TestNativePrivateHostDuringRestart(t *testing.T) {
	// An empty agent models the interval before restart gathering completes.
	a, err := ice.NewAgent(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	p := &ICEPath{agent: a, cfg: ICEConfig{InterfaceFilter: func(string) bool { return true }}}
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	want := false
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, err := i.Addrs()
		if err != nil {
			t.Fatal(err)
		}
		for _, addr := range as {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil {
				t.Fatal(err)
			}
			ip := prefix.Addr().Unmap()
			if ip.IsPrivate() || cgnat.Contains(ip) {
				want = true
			}
		}
	}
	if !want {
		t.Skip("host has no private address")
	}
	if !p.hasPrivateHost() {
		t.Fatal("empty-candidate native agent lost private host inventory")
	}
	if !p.remoteIPAllowed(netip.MustParseAddr("10.0.0.9")) {
		t.Fatal("private peer refused during native restart")
	}
}
