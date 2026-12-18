package path

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/transportcfg"
	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
	"github.com/pion/turn/v5"
)

// absentAddr is configured on no interface: a removed address unrelated to
// the selected pair, which trigger T1 must ignore once the base is known.
var absentAddr = netip.MustParseAddr("192.0.2.1")

// natSTUN answers every Binding request with a mapping on another address and
// the next port, like a NAT that changes the port; each answer uses a new
// address, so a regather gets new mappings.
func natSTUN(t *testing.T) string { return fakeSTUN(t, false) }

// fakeSTUN with forge first sends each requester a forged answer (unknown
// transaction id, other address) from another socket, then the real one.
func fakeSTUN(t *testing.T, forge bool) string {
	t.Helper()
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	forger := forgerSocket(t)
	var answers atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			n, a, e := srv.ReadFromUDP(buf)
			if e != nil {
				return
			}
			m := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
			if m.Decode() != nil || m.Type != stun.BindingRequest {
				continue
			}
			if forge {
				forgeAnswer(forger, a, &net.UDPAddr{IP: forgedIP, Port: a.Port})
				time.Sleep(50 * time.Millisecond)
			}
			ip := net.IPv4(203, 0, 113, byte(10+answers.Add(1)%200))
			r := stun.MustBuild(stun.NewTransactionIDSetter(m.TransactionID), stun.BindingSuccess,
				&stun.XORMappedAddress{IP: ip, Port: a.Port%65535 + 1})
			_, _ = srv.WriteToUDP(r.Raw, a)
		}
	}()
	return "stun:" + srv.LocalAddr().String()
}

var forgedIP = net.IPv4(198, 51, 100, 66)

func forgerSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// forgeAnswer sends to an unauthenticated Binding success with a transaction
// id nobody asked for, claiming mapped.
func forgeAnswer(c *net.UDPConn, to, mapped *net.UDPAddr) {
	r := stun.MustBuild(stun.TransactionID, stun.BindingSuccess, &stun.XORMappedAddress{IP: mapped.IP, Port: mapped.Port})
	_, _ = c.WriteToUDP(r.Raw, to)
}

// loopbackOnly keeps gathering on the loopback servers below fast.
func loopbackOnly(name string) bool {
	i, err := net.InterfaceByName(name)
	return err == nil && i.Flags&net.FlagLoopback != 0
}

func gathered(t *testing.T, cfg ICEConfig, typ ice.CandidateType) (*ICEPath, []ice.Candidate) {
	t.Helper()
	cfg.IncludeLoopback = true
	cfg.InterfaceFilter = loopbackOnly
	p, err := NewICE(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p.WaitGathered(ctx, 5*time.Second)
	cs, err := p.agent.GetLocalCandidates()
	if err != nil {
		t.Fatal(err)
	}
	var out []ice.Candidate
	for _, c := range cs {
		if c.Type() == typ {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		t.Fatalf("no %s candidate gathered", typ)
	}
	return p, out
}

// checkBase selects c and verifies trigger T1 judges its own base address:
// an unrelated removal does not count, losing the base does.
func checkBase(t *testing.T, p *ICEPath, c ice.Candidate) {
	t.Helper()
	p.selMu.Lock()
	p.selLocal = c
	p.selAddrs = append(localAddrsWithLoopback(p.cfg.Net, p.filter(), true), absentAddr)
	p.selMu.Unlock()
	if p.selectedBaseGone() {
		t.Fatalf("%s: unrelated removed address counted as the selected base", c)
	}
	p.cfg.InterfaceFilter = func(string) bool { return false }
	defer func() { p.cfg.InterfaceFilter = loopbackOnly }()
	if !p.selectedBaseGone() {
		t.Fatalf("%s: base address gone but not reported", c)
	}
}

// Pion v4.4.10 signals 0.0.0.0:9 as the related address of server-reflexive
// and relayed candidates (RFC 8839 section 5.1) and keeps no local copy, so
// the base socket and address must come from what this side holds itself.
func TestServerReflexiveBaseWithoutRelatedAddress(t *testing.T) {
	p, cs := gathered(t, ICEConfig{Servers: []transportcfg.ICEServer{{URLs: []string{natSTUN(t)}}}}, ice.CandidateTypeServerReflexive)
	remote, err := ice.NewCandidateHost(&ice.CandidateHostConfig{Network: "udp", Address: "127.0.0.1", Port: 9999, Component: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if info := p.storePair(c, remote); info.Kind != Direct {
			t.Fatalf("%s: path kind %v", c, info.Kind)
		}
		s, a := p.selectedSocket()
		if s == nil || a == nil {
			t.Fatalf("%s: no base socket for the direct path", c)
		}
		if got := s.LocalAddr().(*net.UDPAddr).Port; got%65535+1 != c.Port() {
			t.Fatalf("%s: base socket port %d, want the socket the mapping %d was learnt on", c, got, c.Port())
		}
		checkBase(t, p, c)
	}
}

// checkServerReflexive requires the direct path to find each srflx
// candidate's base socket (the fake server maps to the next port).
func checkServerReflexive(t *testing.T, p *ICEPath, cs []ice.Candidate) {
	t.Helper()
	remote, err := ice.NewCandidateHost(&ice.CandidateHostConfig{Network: "udp", Address: "127.0.0.1", Port: 9999, Component: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		p.storePair(c, remote)
		if s, _ := p.selectedSocket(); s == nil || s.LocalAddr().(*net.UDPAddr).Port%65535+1 != c.Port() {
			t.Fatalf("%s: base socket not found", c)
		}
	}
}

// Another sender that reaches the sockets first (same LAN, open NAT
// mapping) can neither replace the server's answer nor make a mapping
// ambiguous by claiming it on another socket.
func TestServerReflexiveBaseIgnoresForgedAnswers(t *testing.T) {
	p, cs := gathered(t, ICEConfig{Servers: []transportcfg.ICEServer{{URLs: []string{fakeSTUN(t, true)}}}}, ice.CandidateTypeServerReflexive)
	all, err := p.agent.GetLocalCandidates()
	if err != nil {
		t.Fatal(err)
	}
	forger := forgerSocket(t)
	for _, h := range all {
		if h.Type() != ice.CandidateTypeHost {
			continue
		}
		for _, c := range cs {
			forgeAnswer(forger, &net.UDPAddr{IP: net.ParseIP(h.Address()), Port: h.Port()}, &net.UDPAddr{IP: net.ParseIP(c.Address()), Port: c.Port()})
		}
	}
	time.Sleep(100 * time.Millisecond)
	checkServerReflexive(t, p, cs)
	p.sockets.mu.Lock()
	defer p.sockets.mu.Unlock()
	for a := range p.sockets.bases {
		if a.Addr() == netip.AddrFrom4([4]byte(forgedIP.To4())) {
			t.Fatalf("forged mapping %s learnt", a)
		}
	}
}

// Sockets live for one gather: an ICE restart (or the regather after an
// address comes back) opens new ones, whose new mappings are learnt, and the
// old ones are forgotten with their sockets.
func TestServerReflexiveBaseAfterRestart(t *testing.T) {
	p, before := gathered(t, ICEConfig{Servers: []transportcfg.ICEServer{{URLs: []string{natSTUN(t)}}}}, ice.CandidateTypeServerReflexive)
	checkServerReflexive(t, p, before)
	if err := p.agent.Restart("", ""); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p.WaitGathered(ctx, 5*time.Second)
	cs, err := p.agent.GetLocalCandidates()
	if err != nil {
		t.Fatal(err)
	}
	var after []ice.Candidate
	for _, c := range cs {
		if c.Type() == ice.CandidateTypeServerReflexive {
			after = append(after, c)
		}
	}
	if len(after) == 0 {
		t.Fatal("no server-reflexive candidate after restart")
	}
	for _, c := range after {
		for _, b := range before {
			if c.Address() == b.Address() {
				t.Fatalf("mapping %s unchanged across the restart", c.Address())
			}
		}
	}
	checkServerReflexive(t, p, after)
	p.sockets.mu.Lock()
	defer p.sockets.mu.Unlock()
	for _, b := range before {
		if a, _ := candidateAddr(b); p.sockets.bases[a] != "" {
			t.Fatalf("closed socket's mapping %s still known", a)
		}
	}
}

// On one socket, every answer to a request it sent replaces the previous
// mapping; answers nobody asked for are ignored.
func TestLaterAnswerReplacesBase(t *testing.T) {
	n := &socketNet{p: &ICEPath{}, sockets: map[string]*iceSocket{}}
	raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := n.wrapUDP(raw).(*iceSocket)
	defer s.Close()
	srv := forgerSocket(t)
	forger := forgerSocket(t)
	local := s.LocalAddr().String()
	learnt := func(want netip.AddrPort) {
		t.Helper()
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			n.mu.Lock()
			got, ok := n.bases[want]
			size := len(n.bases)
			n.mu.Unlock()
			if ok && got == local && size == 1 {
				return
			}
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		t.Fatalf("bases %v, want only %s -> %s", n.bases, want, local)
	}
	for _, mapped := range []netip.AddrPort{netip.MustParseAddrPort("203.0.113.7:4000"), netip.MustParseAddrPort("203.0.113.8:4001")} {
		req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
		if _, err := s.WriteTo(req.Raw, srv.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		forgeAnswer(forger, raw.LocalAddr().(*net.UDPAddr), &net.UDPAddr{IP: forgedIP, Port: 1})
		time.Sleep(20 * time.Millisecond)
		r := stun.MustBuild(stun.NewTransactionIDSetter(req.TransactionID), stun.BindingSuccess, &stun.XORMappedAddress{IP: mapped.Addr().AsSlice(), Port: int(mapped.Port())})
		if _, err := srv.WriteToUDP(r.Raw, raw.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		learnt(mapped)
	}
}

// A server-reflexive socket prepared before the session keeps its base
// through Transfer.
func TestPreparedServerReflexiveBase(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	pre := PrepareCandidates(ctx, ICEConfig{IncludeLoopback: true, InterfaceFilter: loopbackOnly}, natSTUN(t))
	defer pre.Close()
	<-pre.done
	p, err := NewICE(ICEConfig{IncludeLoopback: true, InterfaceFilter: loopbackOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := pre.Transfer(ctx, p); err != nil {
		t.Fatal(err)
	}
	cs, err := p.agent.GetLocalCandidates()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := ice.NewCandidateHost(&ice.CandidateHostConfig{Network: "udp", Address: "127.0.0.1", Port: 9999, Component: 1})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range cs {
		if c.Type() != ice.CandidateTypeServerReflexive {
			continue
		}
		found = true
		if !strings.Contains(c.Marshal(), " raddr 0.0.0.0 rport 9") {
			t.Fatalf("prepared %q reveals its base port", c.Marshal())
		}
		p.storePair(c, remote)
		if s, _ := p.selectedSocket(); s == nil || s.LocalAddr().(*net.UDPAddr).Port%65535+1 != c.Port() {
			t.Fatalf("%s: prepared base socket not found", c)
		}
	}
	if !found {
		t.Fatal("no prepared server-reflexive candidate")
	}
}

func TestRelayedBaseWithoutRelatedAddress(t *testing.T) {
	for _, proto := range []string{"udp", "tcp"} {
		t.Run(proto, func(t *testing.T) {
			url := turnServer(t, proto)
			p, cs := gathered(t, ICEConfig{AllowRelay: true, Servers: []transportcfg.ICEServer{{URLs: []string{url}, Username: "u", Credential: "c"}}}, ice.CandidateTypeRelay)
			for _, c := range cs {
				if r := c.(*ice.CandidateRelay).RelayProtocol(); r != proto {
					t.Fatalf("%s: relay protocol %s, want %s", c, r, proto)
				}
				checkBase(t, p, c)
			}
		})
	}
}

// What this side signals carries no local address of a server-reflexive or
// relayed candidate.
func TestSignalledCandidatesKeepBasePrivate(t *testing.T) {
	p, _ := gathered(t, ICEConfig{AllowRelay: true, Servers: []transportcfg.ICEServer{
		{URLs: []string{natSTUN(t)}}, {URLs: []string{turnServer(t, "udp")}, Username: "u", Credential: "c"}}}, ice.CandidateTypeRelay)
	info, err := p.Local()
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range info.Candidates {
		if c, err := ice.UnmarshalCandidate(raw); err == nil && c.Type() != ice.CandidateTypeHost && !strings.Contains(raw, " raddr 0.0.0.0 rport 9") {
			t.Fatalf("signalled %q reveals its base", raw)
		}
	}
}

// Only a server's answer names a base: ICE check answers (MESSAGE-INTEGRITY)
// and requests do not.
func TestLearntAddr(t *testing.T) {
	mapped := &stun.XORMappedAddress{IP: net.IPv4(203, 0, 113, 7), Port: 4000}
	relayed := &relayedAddr{IP: net.IPv4(198, 51, 100, 2), Port: 5000}
	allocate := stun.NewType(stun.MethodAllocate, stun.ClassSuccessResponse)
	for _, tc := range []struct {
		name string
		msg  *stun.Message
		want string
	}{
		{"binding success", stun.MustBuild(stun.TransactionID, stun.BindingSuccess, mapped, stun.Fingerprint), "203.0.113.7:4000"},
		{"ice check answer", stun.MustBuild(stun.TransactionID, stun.BindingSuccess, mapped, stun.NewShortTermIntegrity("pwd"), stun.Fingerprint), ""},
		{"binding request", stun.MustBuild(stun.TransactionID, stun.BindingRequest, mapped), ""},
		{"allocate success", stun.MustBuild(stun.TransactionID, allocate, relayed, mapped, stun.NewShortTermIntegrity("pwd")), "198.51.100.2:5000"},
	} {
		a, ok := learntAddr(tc.msg.Raw)
		if got := a.String(); ok != (tc.want != "") || (ok && got != tc.want) {
			t.Fatalf("%s: got %s %v, want %q", tc.name, got, ok, tc.want)
		}
	}
	if _, ok := learntAddr([]byte{0x40, 0x01}); ok {
		t.Fatal("non-STUN datagram learnt")
	}
	n, a := &socketNet{}, netip.MustParseAddrPort("203.0.113.7:4000")
	n.setBase(a, "127.0.0.1:1")
	n.setBase(a, "127.0.0.1:2")
	if n.bases[a] != "" {
		t.Fatalf("mapping claimed by two sockets resolved to %q", n.bases[a])
	}
}

// Only answers to the socket's own Binding (not ICE check) and Allocate
// requests count.
func TestServerRequests(t *testing.T) {
	allocate := stun.NewType(stun.MethodAllocate, stun.ClassRequest)
	success := stun.NewType(stun.MethodAllocate, stun.ClassSuccessResponse)
	relayed := &relayedAddr{IP: net.IPv4(198, 51, 100, 2), Port: 5000}
	var r serverRequests
	r.sent(stun.MustBuild(stun.TransactionID, stun.BindingRequest, stun.NewUsername("a:b"), stun.NewShortTermIntegrity("pwd")).Raw)
	r.sent([]byte{0x40, 0x00, 0x00, 0x01})
	if r.waiting.Load() {
		t.Fatal("ICE check or data noted as a server request")
	}
	req := stun.MustBuild(stun.TransactionID, allocate)
	r.sent(req.Raw)
	if _, ok := r.answer(stun.MustBuild(stun.TransactionID, success, relayed).Raw); ok || !r.waiting.Load() {
		t.Fatal("Allocate answer with a foreign transaction id accepted")
	}
	if a, ok := r.answer(stun.MustBuild(stun.NewTransactionIDSetter(req.TransactionID), success, relayed).Raw); !ok || a.String() != "198.51.100.2:5000" || r.waiting.Load() {
		t.Fatalf("own Allocate answer: %s %v", a, ok)
	}
}

type relayedAddr stun.XORMappedAddress

func (a *relayedAddr) AddTo(m *stun.Message) error {
	return (*stun.XORMappedAddress)(a).AddToAs(m, stun.AttrXORRelayedAddress)
}

func turnServer(t *testing.T, proto string) string {
	t.Helper()
	gen := &turn.RelayAddressGeneratorStatic{RelayAddress: net.IPv4(127, 0, 0, 1), Address: "127.0.0.1"}
	cfg := turn.ServerConfig{Realm: "test", AuthHandler: func(ra *turn.RequestAttributes) (string, []byte, bool) {
		return ra.Username, turn.GenerateAuthKey(ra.Username, ra.Realm, "c"), true
	}}
	var addr string
	if proto == "udp" {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = pc.LocalAddr().String()
		cfg.PacketConnConfigs = []turn.PacketConnConfig{{PacketConn: pc, RelayAddressGenerator: gen}}
	} else {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = l.Addr().String()
		cfg.ListenerConfigs = []turn.ListenerConfig{{Listener: l, RelayAddressGenerator: gen}}
	}
	s, err := turn.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return "turn:" + addr + "?transport=" + proto
}
