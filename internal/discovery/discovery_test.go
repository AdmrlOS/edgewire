package discovery

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/lancred"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
)

const testDev = "22222222-2222-4222-8222-222222222222"

func loopbacks(t *testing.T) []net.Interface {
	t.Helper()
	all, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var out []net.Interface
	for _, i := range all {
		if i.Flags&net.FlagLoopback != 0 && i.Flags&net.FlagUp != 0 {
			out = append(out, i)
		}
	}
	if len(out) == 0 {
		t.Skip("no loopback interface")
	}
	return out
}

func cert(disc byte) *lancred.DeviceCert {
	return &lancred.DeviceCert{Dev: testDev, Disc: bytes.Repeat([]byte{disc}, 16), LANPort: 47740}
}

func TestNameAndParse(t *testing.T) {
	l := Label(bytes.Repeat([]byte{7}, 16), testDev)
	if len(l) != 24 || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz234567") != "" {
		t.Fatalf("label %q", l)
	}
	if Name(bytes.Repeat([]byte{7}, 16), testDev) != l+".local." {
		t.Fatal("name")
	}
	for _, s := range []string{testDev, testDev + ".admrl", testDev + ".admrl.", strings.ToUpper(testDev), strings.ToUpper(testDev) + ".ADMRL."} {
		if u, ok := ParseDeviceName(s); !ok || u != testDev {
			t.Errorf("%q -> %q %v", s, u, ok)
		}
	}
	for _, s := range []string{"", testDev + ".local", testDev + ".admrl.co", "x" + testDev, testDev + "..", "host.admrl"} {
		if _, ok := ParseDeviceName(s); ok {
			t.Errorf("%q accepted", s)
		}
	}
}

func startResponder(t *testing.T, c *lancred.DeviceCert) *Responder {
	t.Helper()
	r := NewResponder(ResponderOptions{Interfaces: loopbacks(t), IncludeLoopback: true})
	if err := r.Update(c); err != nil {
		t.Skipf("responder cannot bind 5353 here: %v", err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func TestResolveLoopback(t *testing.T) {
	c := cert(1)
	r := startResponder(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := Resolve(ctx, c, ResolveOptions{Interfaces: loopbacks(t), IncludeLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	ok := false
	for _, a := range addrs {
		ok = ok || a.IsLoopback()
	}
	if !ok {
		t.Fatalf("addresses %v", addrs)
	}
	if r.Sent() == 0 {
		t.Fatal("no answer counted")
	}
	// The wrong key, and the raw UUID, get no answer.
	sent := r.Sent()
	for _, other := range []*lancred.DeviceCert{cert(2), {Dev: "33333333-3333-4333-8333-333333333333", Disc: c.Disc}} {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		if _, err := Resolve(ctx, other, ResolveOptions{Interfaces: loopbacks(t), IncludeLoopback: true, Budget: 1500 * time.Millisecond}); err == nil {
			t.Error("unkeyed or wrong-key name answered")
		}
		cancel()
	}
	if r.Sent() != sent {
		t.Fatalf("responder answered %d foreign queries", r.Sent()-sent)
	}
	// Restart on name change: the old name stops answering.
	if err := r.Update(cert(3)); err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel2()
	if _, err := Resolve(ctx2, c, ResolveOptions{Interfaces: loopbacks(t), IncludeLoopback: true, Budget: 1500 * time.Millisecond}); err == nil {
		t.Fatal("old name still answered after update")
	}
	ctx3, cancel3 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel3()
	if _, err := Resolve(ctx3, cert(3), ResolveOptions{Interfaces: loopbacks(t), IncludeLoopback: true}); err != nil {
		t.Fatalf("new name: %v", err)
	}
}

// listen5353 joins the IPv4 group on loopback as a passive observer.
func listen5353(t *testing.T) *ipv4.PacketConn {
	t.Helper()
	lc := net.ListenConfig{Control: reuseControl}
	l, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:5353")
	if err != nil {
		t.Skipf("cannot bind 5353: %v", err)
	}
	p := ipv4.NewPacketConn(l)
	for _, i := range loopbacks(t) {
		_ = p.JoinGroup(&i, group4)
	}
	_ = p.SetMulticastLoopback(true)
	t.Cleanup(func() { p.Close() })
	return p
}

func ask(t *testing.T, conn *net.UDPConn, to *net.UDPAddr, name string, qtype dnsmessage.Type, class dnsmessage.Class) {
	t.Helper()
	n, err := dnsmessage.NewName(name)
	if err != nil {
		t.Fatal(err)
	}
	b, err := (&dnsmessage.Message{Questions: []dnsmessage.Question{{Name: n, Type: qtype, Class: class}}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteTo(b, to); err != nil {
		t.Fatal(err)
	}
}

// TestResponderSendsNothingUnsolicited: across start, name change and stop,
// and for DNS-SD, PTR, ANY and wrong-name questions, no packet ever reaches
// the multicast group from the responder, and only a keyed A question from
// an ephemeral port is answered (by unicast).
func TestResponderSendsNothingUnsolicited(t *testing.T) {
	obs := listen5353(t)
	c := cert(4)
	r := startResponder(t, c)
	q, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	// Questions go to the group on loopback from an ephemeral port, as
	// pion's client sends them (unicast to a shared 5353 reaches only one
	// of the reusing sockets).
	qp := ipv4.NewPacketConn(q)
	lo := loopbacks(t)[0]
	if err := qp.SetMulticastInterface(&lo); err != nil {
		t.Skip(err)
	}
	_ = qp.SetMulticastLoopback(true)
	to := group4
	for _, n := range []string{"_services._dns-sd._udp.local.", "_edgewire._udp.local."} {
		ask(t, q, to, n, dnsmessage.TypePTR, dnsmessage.ClassINET)
	}
	ask(t, q, to, Name(c.Disc, c.Dev), dnsmessage.TypeALL, dnsmessage.ClassINET)
	ask(t, q, to, Name(c.Disc, c.Dev), dnsmessage.TypeTXT, dnsmessage.ClassINET)
	ask(t, q, to, testDev+".local.", dnsmessage.TypeA, dnsmessage.ClassINET)
	// Other responders on the host (mDNSResponder, avahi) may answer the
	// DNS-SD questions; ours must not, so count by its own write counter.
	time.Sleep(700 * time.Millisecond)
	if r.Sent() != 0 {
		t.Fatalf("answered %d non-keyed or non-address questions", r.Sent())
	}
	ask(t, q, to, Name(c.Disc, c.Dev), dnsmessage.TypeA, dnsmessage.ClassINET)
	b := make([]byte, 1500)
	deadline := time.Now().Add(2 * time.Second)
	for {
		_ = q.SetReadDeadline(deadline)
		n, _, err := q.ReadFrom(b)
		if err != nil {
			t.Fatalf("keyed question unanswered: %v", err)
		}
		var m dnsmessage.Message
		if m.Unpack(b[:n]) != nil || len(m.Answers) != 1 || m.Answers[0].Header.Name.String() != Name(c.Disc, c.Dev) {
			continue // another host responder
		}
		if m.Answers[0].Header.Type != dnsmessage.TypeA || m.Answers[0].Header.TTL != ResponseTTL {
			t.Fatalf("answer %+v", m)
		}
		break
	}
	if r.Sent() != 1 {
		t.Fatalf("sent %d", r.Sent())
	}
	_ = r.Update(cert(5))
	_ = r.Close()
	// The observer saw only our own questions? No: questions went unicast to
	// 127.0.0.1:5353, which a group member bound to 5353 may also receive
	// on some systems; it must never see a response.
	_ = obs.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	for {
		n, _, _, err := obs.ReadFrom(b)
		if err != nil {
			break
		}
		var m dnsmessage.Message
		if m.Unpack(b[:n]) == nil && m.Header.Response {
			for _, a := range m.Answers {
				if strings.HasSuffix(a.Header.Name.String(), ".local.") && len(a.Header.Name.String()) == 31 {
					t.Fatal("a keyed response reached the multicast group")
				}
			}
		}
	}
}

// TestResponderIgnoresMulticastQM: a QM question from port 5353 gets no reply.
func TestResponderIgnoresMulticastQM(t *testing.T) {
	c := cert(6)
	r := startResponder(t, c)
	run := r.run
	n, _ := dnsmessage.NewName(Name(c.Disc, c.Dev))
	pkt, _ := (&dnsmessage.Message{Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
	var idx int
	for i := range run.ifaces {
		idx = i
	}
	src := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: mdnsPort}
	if r.handle(run, pkt, idx, group4.IP, src, false) != nil {
		t.Fatal("QM from 5353 answered")
	}
	qu, _ := (&dnsmessage.Message{Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET | qClassUnicast}}}).Pack()
	if r.handle(run, qu, idx, group4.IP, src, false) == nil {
		t.Fatal("QU unanswered")
	}
	// Inbound cap: at most MaxInboundPerIf packets per second per interface.
	run.lim = map[int]*window{}
	answered := 0
	for i := 0; i < 2*MaxInboundPerIf; i++ {
		run.ans = map[answerKey]time.Time{}
		if r.handle(run, qu, idx, group4.IP, src, false) != nil {
			answered++
		}
	}
	if answered != MaxInboundPerIf {
		t.Fatalf("answered %d, want %d", answered, MaxInboundPerIf)
	}
}
