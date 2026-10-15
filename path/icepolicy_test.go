package path

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/signal"
	"github.com/pion/ice/v4"
)

func candLine(ip string, port int, typ string) string {
	return fmt.Sprintf("candidate:1 1 udp 2130706431 %s %d typ %s", ip, port, typ)
}

// noHosts gathers no host candidates, so the private-peer rule has nothing
// to infer "we are on a LAN" from.
func noHosts(string) bool { return false }

func newPolicyICE(t *testing.T, cfg ICEConfig) *ICEPath {
	t.Helper()
	p, err := NewICE(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

// L3: address classes a signalling frame may make us probe.
func TestICERemoteCandidateAddressPolicy(t *testing.T) {
	strict := newPolicyICE(t, ICEConfig{InterfaceFilter: noHosts})
	for _, ip := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "224.0.0.1", "ff02::1", "0.0.0.0", "::",
		"10.1.2.3", "172.16.0.9", "192.168.1.1", "100.64.0.1", "fd00::5"} {
		if _, ok := strict.acceptCandidate(candLine(ip, 4000, "host")); ok {
			t.Errorf("%s accepted without AllowPrivatePeers", ip)
		}
	}
	if _, ok := strict.acceptCandidate(candLine("203.0.113.7", 4000, "host")); !ok {
		t.Error("public address refused")
	}
	if _, ok := strict.acceptCandidate("candidate:1 1 udp 2130706431 evil.example.com 4000 typ host"); ok {
		t.Error("hostname candidate accepted")
	}

	priv := newPolicyICE(t, ICEConfig{InterfaceFilter: noHosts, AllowPrivatePeers: true})
	for ip, want := range map[string]bool{"10.1.2.3": true, "100.64.0.1": true, "192.168.1.1": true, "fd00::5": true,
		"169.254.169.254": false, "127.0.0.1": false, "224.0.0.1": false, "0.0.0.0": false, "fe80::1": false} {
		if _, ok := priv.acceptCandidate(candLine(ip, 4000, "host")); ok != want {
			t.Errorf("AllowPrivatePeers: %s accepted=%v want %v", ip, ok, want)
		}
	}

	lo := newPolicyICE(t, ICEConfig{IncludeLoopback: true, InterfaceFilter: noHosts})
	if _, ok := lo.acceptCandidate(candLine("127.0.0.1", 4000, "host")); !ok {
		t.Error("loopback refused although IncludeLoopback is set")
	}
}

func TestICEPrivateHostDetection(t *testing.T) {
	host := func(ip string) ice.Candidate {
		c, err := ice.NewCandidateHost(&ice.CandidateHostConfig{Network: "udp", Address: ip, Port: 1, Component: 1})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if privateHostIn([]ice.Candidate{host("203.0.113.1"), host("127.0.0.1")}) {
		t.Error("public+loopback counted as private")
	}
	for _, ip := range []string{"10.0.0.2", "192.168.0.2", "100.64.1.1", "fd00::2"} {
		if !privateHostIn([]ice.Candidate{host("203.0.113.1"), host(ip)}) {
			t.Errorf("%s not detected as private host", ip)
		}
	}
}

func TestICECandidateCapPerGeneration(t *testing.T) {
	p := newPolicyICE(t, ICEConfig{InterfaceFilter: noHosts})
	for i := 0; i < maxRemoteCands; i++ {
		if _, ok := p.acceptCandidate(candLine("203.0.113.7", 4000+i, "host")); !ok {
			t.Fatalf("candidate %d refused", i)
		}
	}
	if _, ok := p.acceptCandidate(candLine("203.0.113.7", 9000, "host")); ok {
		t.Fatal("candidate beyond the cap accepted")
	}
	// A new generation resets the count.
	p.mu.Lock()
	p.remoteCands = 0
	p.mu.Unlock()
	if _, ok := p.acceptCandidate(candLine("203.0.113.7", 9000, "host")); !ok {
		t.Fatal("cap did not reset")
	}
}

func TestICEFrameLengthCaps(t *testing.T) {
	long := func(n int) string { return strings.Repeat("a", n) }
	for _, tc := range []struct {
		f  signal.Frame
		ok bool
	}{
		{signal.Frame{T: signal.TCand, Cand: long(512)}, true},
		{signal.Frame{T: signal.TCand, Cand: long(513)}, false},
		{signal.Frame{T: signal.TRestart, Ufrag: long(256), Pwd: long(256)}, true},
		{signal.Frame{T: signal.TRestart, Ufrag: long(257), Pwd: "x"}, false},
		{signal.Frame{T: signal.TRestart, Ufrag: "x", Pwd: long(257)}, false},
	} {
		if frameOK(tc.f) != tc.ok {
			t.Errorf("frameOK(%d/%d/%d) != %v", len(tc.f.Cand), len(tc.f.Ufrag), len(tc.f.Pwd), tc.ok)
		}
	}
	p := newPolicyICE(t, ICEConfig{InterfaceFilter: noHosts})
	if _, ok := p.acceptCandidate(candLine("203.0.113.7", 4000, "host") + strings.Repeat(" ", 600)); ok {
		t.Error("oversize candidate line accepted")
	}
}

func TestICERemoteRestartLimits(t *testing.T) {
	p := newPolicyICE(t, ICEConfig{InterfaceFilter: noHosts})
	now := time.Unix(1000, 0)
	p.now = func() time.Time { return now }
	p.gen.Store(3)
	if p.remoteRestartOK(5) {
		t.Fatal("generation jump of 2 accepted")
	}
	if p.remoteRestartOK(1<<32 - 1) {
		t.Fatal("huge generation accepted")
	}
	if !p.remoteRestartOK(4) {
		t.Fatal("next generation refused")
	}
	p.gen.Store(4)
	now = now.Add(RemoteRestartInterval - time.Second)
	if p.remoteRestartOK(5) {
		t.Fatal("second remote restart inside the interval accepted")
	}
	now = now.Add(2 * time.Second)
	if !p.remoteRestartOK(5) {
		t.Fatal("restart after the interval refused")
	}
	// onRemoteCreds ignores a skipped generation without touching state.
	p.gen.Store(4)
	p.onRemoteCreds(context.Background(), signal.Frame{T: signal.TRestart, G: 9, Ufrag: "u", Pwd: "p"})
	if p.gen.Load() != 4 {
		t.Fatal("generation moved on a skipped restart")
	}
}

// L15: the peer's TURN allocation shows up as a peer-reflexive candidate
// from the TURN server's address and must count as relayed.
func TestICEPairViaTURNIsRelayed(t *testing.T) {
	p := newPolicyICE(t, ICEConfig{InterfaceFilter: noHosts, Servers: []grant.ICEServer{
		{URLs: []string{"turn:203.0.113.50:3478?transport=udp"}, Username: "u", Credential: "c"}}})
	mk := func(typ, addr string) ice.Candidate {
		t.Helper()
		var c ice.Candidate
		var err error
		switch typ {
		case "prflx":
			c, err = ice.NewCandidatePeerReflexive(&ice.CandidatePeerReflexiveConfig{Network: "udp", Address: addr, Port: 5000, Component: 1})
		case "srflx":
			c, err = ice.NewCandidateServerReflexive(&ice.CandidateServerReflexiveConfig{Network: "udp", Address: addr, Port: 5000, Component: 1})
		default:
			c, err = ice.NewCandidateHost(&ice.CandidateHostConfig{Network: "udp", Address: addr, Port: 5000, Component: 1})
		}
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	local := mk("host", "198.51.100.2")
	for _, tc := range []struct {
		remote ice.Candidate
		want   Kind
	}{
		{mk("prflx", "203.0.113.50"), RelayUDP},
		{mk("srflx", "203.0.113.50"), RelayUDP},
		{mk("prflx", "203.0.113.99"), Direct},
		{mk("host", "203.0.113.50"), Direct}, // a host candidate is what it says it is
	} {
		p.onPair(local, tc.remote)
		if got := p.Path().Kind; got != tc.want {
			t.Errorf("%s %s: kind %v, want %v", tc.remote.Type(), tc.remote.Address(), got, tc.want)
		}
	}
}

func TestICERemoteAddrFilter(t *testing.T) {
	deny := netip.MustParsePrefix("203.0.113.0/24")
	p := newPolicyICE(t, ICEConfig{InterfaceFilter: noHosts, RemoteAddrFilter: func(ip net.IP) bool {
		a, _ := netip.AddrFromSlice(ip)
		return !deny.Contains(a.Unmap())
	}})
	if _, ok := p.acceptCandidate(candLine("203.0.113.7", 4000, "host")); ok {
		t.Error("filtered address accepted")
	}
	if _, ok := p.acceptCandidate(candLine("198.51.100.7", 4000, "host")); !ok {
		t.Error("unfiltered address refused")
	}
	// the filter does not widen the built-in policy
	if _, ok := p.acceptCandidate(candLine("127.0.0.1", 4000, "host")); ok {
		t.Error("loopback accepted")
	}
}

// onPair records the selected pair's endpoints.
func TestICEPairRecordsEndpoints(t *testing.T) {
	p := newPolicyICE(t, ICEConfig{InterfaceFilter: noHosts})
	mk := func(addr string, port int) ice.Candidate {
		c, err := ice.NewCandidateHost(&ice.CandidateHostConfig{Network: "udp", Address: addr, Port: port, Component: 1})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	p.onPair(mk("192.168.15.10", 51234), mk("2001:db8::1", 40011))
	got := p.Path()
	if got.Local != "192.168.15.10:51234" || got.Remote != "[2001:db8::1]:40011" {
		t.Errorf("endpoints %q -> %q", got.Local, got.Remote)
	}
}
