package e2e

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/client"
	"github.com/AdmrlOS/edgewire/forward"
	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/meter"
	"github.com/AdmrlOS/edgewire/path"
	"github.com/AdmrlOS/edgewire/server"
	"github.com/AdmrlOS/edgewire/session"
	"github.com/AdmrlOS/edgewire/signal"
	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
)

func tcpEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func udpEcho(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			pc.WriteTo(b[:n], a)
		}
	}()
	return pc.LocalAddr().String()
}

type result struct {
	s   session.Session
	err error
}

// connect runs Accept and Dial concurrently, the way the backend's ew.open
// round trip sequences them.
func connect(t *testing.T, env *testkit.Env, ts forward.Targets, csig, dsig signal.Signaler, copt client.Options, sopt server.Options) (cli, dev result) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	answer := make(chan signal.ICEInfo, 1)
	sopt.Trust, sopt.Key, sopt.IncludeLoopback = env.Trust, env.DeviceKey, true
	sopt.Answer = func(i signal.ICEInfo) error { answer <- i; return nil }
	copt.Key, copt.IncludeLoopback = env.ClientKey, true
	if copt.Trust == nil {
		copt.Trust = env.Trust
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		dev.s, dev.err = server.Accept(ctx, env.Signed, dsig, ts, sopt)
		if dev.err != nil {
			close(answer) // unblock the client side like a rejected open would
		}
	}()
	go func() {
		defer wg.Done()
		info, ok := <-answer
		if !ok {
			cli.err = errors.New("device rejected open")
			return
		}
		if _, ok := csig.(dropCand); ok {
			info.Candidates = nil // the answer must not leak a usable path either
		}
		cli.s, cli.err = client.Dial(ctx, env.Signed, info, csig, copt)
	}()
	wg.Wait()
	t.Cleanup(func() {
		if cli.s != nil {
			cli.s.Close(session.OK, "")
		}
		if dev.s != nil {
			dev.s.Close(session.OK, "")
		}
	})
	return
}

func targetsFor(tcp, udp string) forward.Targets {
	return forward.Targets{
		"web":   {ID: "web", Kind: forward.KindTCP, Address: tcp},
		"telem": {ID: "telem", Kind: forward.KindUDP, Address: udp},
	}
}

func TestICELoopbackEndToEnd(t *testing.T) {
	tcp, udp := tcpEcho(t), udpEcho(t)
	env := testkit.NewEnv([]string{"web", "telem"}, nil)
	cs, ds := signal.NewMemPair()
	var mu sync.Mutex
	var recs []meter.UsageRecord
	cli, dev := connect(t, env, targetsFor(tcp, udp), cs, ds, client.Options{}, server.Options{
		Usage: func(r meter.UsageRecord) { mu.Lock(); recs = append(recs, r); mu.Unlock() }, UsageInterval: 200 * time.Millisecond,
	})
	if cli.err != nil || dev.err != nil {
		t.Fatalf("client=%v device=%v", cli.err, dev.err)
	}
	if g := cli.s.TLS().CurveID; g != tls.SecP384r1MLKEM1024 {
		t.Fatalf("negotiated group %v, want SecP384r1MLKEM1024", g)
	}
	if k := cli.s.Path().Kind; k != path.Direct {
		t.Fatalf("path kind %v", k)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// reliable stream to a tcp target
	c, err := cli.s.OpenStream(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("ping"))
	b := make([]byte, 4)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "ping" {
		t.Fatalf("%q %v", b, err)
	}
	c.Close()

	// datagram flow to a udp target
	f, err := cli.s.OpenFlow(ctx, "telem")
	if err != nil {
		t.Fatal(err)
	}
	f.Send([]byte("temp=21"))
	got, err := f.Recv(ctx)
	if err != nil || string(got) != "temp=21" {
		t.Fatalf("%q %v", got, err)
	}

	// a stream to a udp target and a flow to a tcp target are both wrong
	if _, err := cli.s.OpenFlow(ctx, "web"); err == nil {
		t.Fatal("flow to tcp target accepted")
	}
	// many parallel stream opens through the real forwarder
	var wg sync.WaitGroup
	for i := 0; i < 300; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := cli.s.OpenStream(ctx, "web")
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			c.Write([]byte("x"))
			if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	time.Sleep(500 * time.Millisecond)
	dev.s.Close(session.OK, "done")
	<-dev.s.Done()
	mu.Lock()
	defer mu.Unlock()
	if len(recs) < 2 || !recs[len(recs)-1].Final {
		t.Fatalf("usage records: %+v", recs)
	}
	var total uint64
	for i, r := range recs {
		if r.SID != env.Grant.SID || r.Seq != uint64(i) {
			t.Fatalf("record %d: %+v", i, r)
		}
		for _, bc := range r.Bytes {
			if bc.Kind != "direct" {
				t.Fatalf("kind %q", bc.Kind)
			}
			total += bc.N
		}
	}
	if total == 0 {
		t.Fatal("no bytes metered")
	}
}

func TestStdioTarget(t *testing.T) {
	if _, err := exec.LookPath("cat"); err != nil {
		t.Skip("no cat")
	}
	env := testkit.NewEnv([]string{"shell"}, nil)
	ts := forward.Targets{"shell": {ID: "shell", Kind: forward.KindStdio, Cmd: func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "cat") }}}
	cs, ds := signal.NewMemPair()
	cli, dev := connect(t, env, ts, cs, ds, client.Options{}, server.Options{})
	if cli.err != nil || dev.err != nil {
		t.Fatal(cli.err, dev.err)
	}
	c, err := cli.s.OpenStream(context.Background(), "shell")
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("via cat\n"))
	b := make([]byte, 8)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "via cat\n" {
		t.Fatalf("%q %v", b, err)
	}
}

func TestUnreachableTarget(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()
	env := testkit.NewEnv([]string{"web"}, nil)
	cs, ds := signal.NewMemPair()
	cli, dev := connect(t, env, forward.Targets{"web": {ID: "web", Kind: forward.KindTCP, Address: dead}}, cs, ds, client.Options{}, server.Options{})
	if cli.err != nil || dev.err != nil {
		t.Fatal(cli.err, dev.err)
	}
	_, err := cli.s.OpenStream(context.Background(), "web")
	var se *session.Error
	if !errors.As(err, &se) || se.Code != session.TargetUnreachable {
		t.Fatalf("want TARGET_UNREACHABLE, got %v", err)
	}
}

func TestTargetAllowlistIsIntersection(t *testing.T) {
	tcp, udp := tcpEcho(t), udpEcho(t)
	// The device allows web+telem+extra, the grant only web.
	ts := targetsFor(tcp, udp)
	ts["extra"] = forward.Target{ID: "extra", Kind: forward.KindTCP, Address: tcp}
	env := testkit.NewEnv([]string{"web"}, nil)
	cs, ds := signal.NewMemPair()
	cli, dev := connect(t, env, ts, cs, ds, client.Options{}, server.Options{})
	if cli.err != nil || dev.err != nil {
		t.Fatal(cli.err, dev.err)
	}
	for _, id := range []string{"extra", "telem", "nothing"} {
		_, err := cli.s.OpenStream(context.Background(), id)
		var se *session.Error
		if !errors.As(err, &se) || se.Code != session.TargetDenied {
			t.Fatalf("%s: want TARGET_DENIED, got %v", id, err)
		}
	}
	// the reverse: a grant target the device does not have refuses the open
	env2 := testkit.NewEnv([]string{"web", "ghost"}, nil)
	cs2, ds2 := signal.NewMemPair()
	_, dev2 := connect(t, env2, ts, cs2, ds2, client.Options{}, server.Options{})
	var se *session.Error
	if !errors.As(dev2.err, &se) || se.Code != session.TargetDenied {
		t.Fatalf("grant target missing on device: %v", dev2.err)
	}
}

func TestAcceptRejectsBadGrants(t *testing.T) {
	tcp, udp := tcpEcho(t), udpEcho(t)
	env := testkit.NewEnv([]string{"web"}, nil)
	cases := map[string]struct {
		mutate func(*grant.SignedGrant)
		code   session.ErrorCode
	}{
		"tampered grant": {func(s *grant.SignedGrant) { s.Grant = append([]byte(nil), s.Grant...); s.Grant[len(s.Grant)-3] ^= 1 }, session.GrantInvalid},
		"unknown kid":    {func(s *grant.SignedGrant) { s.KID = "deadbeefdeadbeef" }, session.GrantInvalid},
		"missing mldsa":  {func(s *grant.SignedGrant) { s.SigMLDSA = nil }, session.GrantInvalid},
		"missing ed":     {func(s *grant.SignedGrant) { s.SigEd = nil }, session.GrantInvalid},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			sg := env.Signed
			tc.mutate(&sg)
			_, ds := signal.NewMemPair()
			called := false
			_, err := server.Accept(context.Background(), sg, ds, targetsFor(tcp, udp), server.Options{
				Trust: env.Trust, Key: env.DeviceKey, Answer: func(signal.ICEInfo) error { called = true; return nil }})
			if err == nil || called || server.CodeFor(err) != tc.code {
				t.Fatalf("err=%v answered=%v code=%v", err, called, server.CodeFor(err))
			}
		})
	}
	t.Run("expired", func(t *testing.T) {
		e := testkit.NewEnv([]string{"web"}, func(g *grant.Grant) {
			g.NBF, g.EXP = time.Now().Add(-10*time.Minute).Unix(), time.Now().Add(-5*time.Minute).Unix()
		})
		_, ds := signal.NewMemPair()
		_, err := server.Accept(context.Background(), e.Signed, ds, targetsFor(tcp, udp), server.Options{
			Trust: e.Trust, Key: e.DeviceKey, Answer: func(signal.ICEInfo) error { return nil }})
		if server.CodeFor(err) != session.GrantExpired {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("wrong device key", func(t *testing.T) {
		e2 := testkit.NewEnv([]string{"web"}, nil)
		_, ds := signal.NewMemPair()
		_, err := server.Accept(context.Background(), env.Signed, ds, targetsFor(tcp, udp), server.Options{
			Trust: env.Trust, Key: e2.DeviceKey, Answer: func(signal.ICEInfo) error { return nil }})
		if server.CodeFor(err) != session.GrantInvalid {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("untrusted issuer", func(t *testing.T) {
		other := testkit.NewEnv([]string{"web"}, nil)
		_, ds := signal.NewMemPair()
		_, err := server.Accept(context.Background(), other.Signed, ds, targetsFor(tcp, udp), server.Options{
			Trust: env.Trust, Key: other.DeviceKey, Answer: func(signal.ICEInfo) error { return nil }})
		if server.CodeFor(err) != session.GrantInvalid {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("rescue grant signed by standard key", func(t *testing.T) {
		e := testkit.NewEnv([]string{"web"}, func(g *grant.Grant) { g.Scope = grant.ScopeRescue; g.Preset = grant.PresetRescue })
		_, ds := signal.NewMemPair()
		_, err := server.Accept(context.Background(), e.Signed, ds, targetsFor(tcp, udp), server.Options{
			Trust: e.Trust, Key: e.DeviceKey, Answer: func(signal.ICEInfo) error { return nil }})
		if server.CodeFor(err) != session.GrantInvalid {
			t.Fatalf("scope confusion accepted: %v", err)
		}
	})
}

func TestLANTargetNeedsAllowLAN(t *testing.T) {
	ts := forward.Targets{"lan": {ID: "lan", Kind: forward.KindTCP, Address: "192.168.1.10:80"}}
	if err := ts.Validate(); err == nil {
		t.Fatal("non-loopback accepted without allow_lan")
	}
	ts["lan"] = forward.Target{ID: "lan", Kind: forward.KindTCP, Address: "192.168.1.10:80", AllowLAN: true}
	if err := ts.Validate(); err != nil {
		t.Fatal(err)
	}
}

// --- NATS ---

func natsURL(t *testing.T) string {
	t.Helper()
	s, err := natsserver.NewServer(&natsserver.Options{Port: -1, NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go s.Start()
	if !s.ReadyForConnections(10 * time.Second) {
		t.Fatal("nats not ready")
	}
	t.Cleanup(s.Shutdown)
	return s.ClientURL()
}

// dropCand discards candidate frames so ICE cannot connect.
type dropCand struct{ signal.Signaler }

func (d dropCand) Send(ctx context.Context, f signal.Frame) error {
	if f.T == signal.TCand || f.T == signal.TEOF {
		return nil
	}
	return d.Signaler.Send(ctx, f)
}

func TestNATSPathFallback(t *testing.T) {
	url := natsURL(t)
	tcp, udp := tcpEcho(t), udpEcho(t)
	env := testkit.NewEnv([]string{"web", "telem"}, func(g *grant.Grant) {
		g.Scope, g.Preset = grant.ScopeRescue, grant.PresetRescue
		g.Paths.NATS = true
	})
	rk := env.Issuer
	env.Trust.Add(rk.KID, grant.ScopeRescue, rk.Key.Public())
	cnc, err := nats.Connect(url)
	if err != nil {
		t.Fatal(err)
	}
	dnc, err := nats.Connect(url)
	if err != nil {
		t.Fatal(err)
	}
	defer cnc.Close()
	defer dnc.Close()
	cs, err := signal.NewNATS(cnc, signal.SideClient, testkit.Dev, env.Grant.SID)
	if err != nil {
		t.Fatal(err)
	}
	ds, err := signal.NewNATS(dnc, signal.SideDevice, testkit.Dev, env.Grant.SID)
	if err != nil {
		t.Fatal(err)
	}
	cli, dev := connect(t, env, targetsFor(tcp, udp), dropCand{cs}, dropCand{ds}, client.Options{ICETimeout: time.Second}, server.Options{})
	if cli.err != nil || dev.err != nil {
		t.Fatalf("client=%v device=%v", cli.err, dev.err)
	}
	if cli.s.Path().Kind != path.NATS || dev.s.Path().Kind != path.NATS {
		t.Fatalf("paths: %v / %v", cli.s.Path().Kind, dev.s.Path().Kind)
	}
	if got := cli.s.TLS().NegotiatedProtocol; got != session.ALPNRescue {
		t.Fatalf("alpn %q", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := cli.s.OpenStream(ctx, "web")
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			c.Write([]byte("nats"))
			b := make([]byte, 4)
			if _, err := io.ReadFull(c, b); err != nil || string(b) != "nats" {
				t.Errorf("%q %v", b, err)
			}
		}()
	}
	wg.Wait()
	f, err := cli.s.OpenFlow(ctx, "telem")
	if err != nil {
		t.Fatal(err)
	}
	f.Send([]byte("d"))
	if got, err := f.Recv(ctx); err != nil || string(got) != "d" {
		t.Fatalf("%q %v", got, err)
	}
	if st := cli.s.Stats(); st.BytesTx[path.NATS] == 0 || st.BytesRx[path.NATS] == 0 || st.BytesTx[path.Direct] != 0 {
		t.Fatalf("stats %+v", st)
	}
}

func TestForceNATS(t *testing.T) {
	url := natsURL(t)
	tcp, udp := tcpEcho(t), udpEcho(t)
	env := testkit.NewEnv([]string{"web"}, func(g *grant.Grant) {
		g.Scope, g.Preset = grant.ScopeRescue, grant.PresetRescue
		g.Paths.NATS = true
	})
	env.Trust.Add(env.Issuer.KID, grant.ScopeRescue, env.Issuer.Key.Public())
	cnc, err := nats.Connect(url)
	if err != nil {
		t.Fatal(err)
	}
	dnc, err := nats.Connect(url)
	if err != nil {
		t.Fatal(err)
	}
	defer cnc.Close()
	defer dnc.Close()
	cs, err := signal.NewNATS(cnc, signal.SideClient, testkit.Dev, env.Grant.SID)
	if err != nil {
		t.Fatal(err)
	}
	ds, err := signal.NewNATS(dnc, signal.SideDevice, testkit.Dev, env.Grant.SID)
	if err != nil {
		t.Fatal(err)
	}
	// No candidate dropping and the default 15 s ICE timeout: only ForceNATS
	// can make this a NATS session quickly.
	start := time.Now()
	cli, dev := connect(t, env, targetsFor(tcp, udp), cs, ds, client.Options{ForceNATS: true, IncludeLoopback: true}, server.Options{})
	if cli.err != nil || dev.err != nil {
		t.Fatalf("client=%v device=%v", cli.err, dev.err)
	}
	if cli.s.Path().Kind != path.NATS {
		t.Fatalf("path %v", cli.s.Path().Kind)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

func TestForceNATSWithoutGrantPathIsNoPath(t *testing.T) {
	tcp, udp := tcpEcho(t), udpEcho(t)
	env := testkit.NewEnv([]string{"web"}, nil)
	cs, ds := signal.NewMemPair()
	cli, _ := connect(t, env, targetsFor(tcp, udp), cs, ds, client.Options{ForceNATS: true}, server.Options{AcceptTimeout: 2 * time.Second})
	var np *client.ErrNoPath
	if !errors.As(cli.err, &np) {
		t.Fatalf("want ErrNoPath, got %v", cli.err)
	}
}

func TestNoPathWithoutNATS(t *testing.T) {
	tcp, udp := tcpEcho(t), udpEcho(t)
	env := testkit.NewEnv([]string{"web"}, nil) // paths.relay=false, paths.nats=false
	cs, ds := signal.NewMemPair()
	cli, _ := connect(t, env, targetsFor(tcp, udp), dropCand{cs}, dropCand{ds}, client.Options{ICETimeout: time.Second}, server.Options{AcceptTimeout: 3 * time.Second})
	var np *client.ErrNoPath
	if !errors.As(cli.err, &np) || !np.RelayNotEntitled {
		t.Fatalf("want NO_PATH with relay hint, got %v", cli.err)
	}
}

func TestServerIgnoresNATSPacketsWithoutGrantPermission(t *testing.T) {
	// paths.nats=false: pkt frames from a hostile NATS publisher must not
	// create a packet path.
	tcp, udp := tcpEcho(t), udpEcho(t)
	env := testkit.NewEnv([]string{"web"}, nil)
	cs, ds := signal.NewMemPair()
	done := make(chan result, 1)
	go func() {
		s, err := server.Accept(context.Background(), env.Signed, ds, targetsFor(tcp, udp), server.Options{
			Trust: env.Trust, Key: env.DeviceKey, IncludeLoopback: true, AcceptTimeout: 2 * time.Second,
			Answer: func(signal.ICEInfo) error { return nil }})
		done <- result{s, err}
	}()
	time.Sleep(300 * time.Millisecond)
	for i := 0; i < 20; i++ {
		cs.Send(context.Background(), signal.Frame{T: signal.TPkt, Pkt: make([]byte, 1200)})
	}
	r := <-done
	if r.err == nil {
		r.s.Close(session.OK, "")
		t.Fatal("session established from forged pkt frames")
	}
}
