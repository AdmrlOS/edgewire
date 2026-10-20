package session

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/accounting"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/quic-go"
)

type pair struct {
	env    *testkit.Env
	cli    *Conn
	dev    *Conn
	cliErr error
	devErr error
}

type pairOpts struct {
	mod       func(*grant.Grant)
	cliMod    func(*Config)
	devMod    func(*Config)
	targets   []string
	allow     func(string) bool
	hsTimeout time.Duration
	// paths replaces the default in-memory packet path.
	paths func(t testing.TB) (cli, dev path.PathConn)
}

// newPair dials a client against a device over an in-memory path.
func newPair(t testing.TB, o pairOpts) *pair {
	t.Helper()
	if o.targets == nil {
		o.targets = []string{"echo", "tcp2", "udp"}
	}
	env := testkit.NewEnv(o.targets, o.mod)
	return newPairEnv(t, env, o)
}

func newPairEnv(t testing.TB, env *testkit.Env, o pairOpts) *pair {
	t.Helper()
	pf := o.paths
	if pf == nil {
		pf = testkit.MemPair
	}
	cp, dp := pf(t)
	allow := o.allow
	if allow == nil {
		allow = func(s string) bool { return s == "echo" || s == "tcp2" || s == "udp" }
	}
	services := func(s string) (string, bool) {
		switch {
		case !allow(s):
			return "", false
		case s == "udp":
			return ProtoUDP, true
		}
		return ProtoTCP, true
	}
	dcfg := Config{CongestionControl: os.Getenv("EW_MEASURE_CC"), Key: env.DeviceKey, Policy: grant.NewSessionPolicy(env.Trust, env.Signed, services), ALPN: ALPNStandard, Path: dp, Services: services,
		HandshakeTimeout: o.hsTimeout, Payload: new(accounting.Counters)}
	ccfg := Config{CongestionControl: os.Getenv("EW_MEASURE_CC"), Key: env.ClientKey, Policy: grant.NewSessionPolicy(env.Trust, env.Signed, nil), ALPN: ALPNStandard, Path: cp, HandshakeTimeout: o.hsTimeout}
	if o.devMod != nil {
		o.devMod(&dcfg)
	}
	if o.cliMod != nil {
		o.cliMod(&ccfg)
	}
	p := &pair{env: env}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); p.dev, p.devErr = Listen(ctx, dcfg) }()
	go func() { defer wg.Done(); p.cli, p.cliErr = Dial(ctx, ccfg) }()
	wg.Wait()
	t.Cleanup(func() {
		if p.cli != nil {
			p.cli.Close(OK, "")
		}
		if p.dev != nil {
			p.dev.Close(OK, "")
		}
	})
	return p
}

func mustPair(t testing.TB, o pairOpts) *pair {
	t.Helper()
	p := newPair(t, o)
	if p.cliErr != nil || p.devErr != nil {
		t.Fatalf("pair: client=%v device=%v", p.cliErr, p.devErr)
	}
	return p
}

// echoServer serves AcceptStream with an echo loop until the session ends.
func echoServer(c *Conn) {
	for {
		s, _, err := c.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go func() { io.Copy(s, s); s.Close() }()
	}
}

func TestHandshakeNegotiatesHybridGroup(t *testing.T) {
	p := mustPair(t, pairOpts{})
	for name, c := range map[string]*Conn{"client": p.cli, "device": p.dev} {
		st := c.TLS()
		if st.CurveID != tls.SecP384r1MLKEM1024 {
			t.Errorf("%s: negotiated group %v, want SecP384r1MLKEM1024", name, st.CurveID)
		}
		if st.NegotiatedProtocol != ALPNStandard {
			t.Errorf("%s: alpn %q", name, st.NegotiatedProtocol)
		}
		if st.Version != tls.VersionTLS13 {
			t.Errorf("%s: tls version %x", name, st.Version)
		}
	}
}

func TestCurveFallbackAndClassicalRefused(t *testing.T) {
	p := mustPair(t, pairOpts{cliMod: func(c *Config) { c.Curves = []tls.CurveID{tls.X25519MLKEM768} }})
	if got := p.cli.TLS().CurveID; got != tls.X25519MLKEM768 {
		t.Fatalf("group %v, want X25519MLKEM768", got)
	}
	// A peer offering only a classical group must not connect.
	q := newPair(t, pairOpts{cliMod: func(c *Config) { c.Curves = []tls.CurveID{tls.X25519} }, hsTimeout: 2 * time.Second})
	if q.cliErr == nil {
		t.Fatal("classical-only client connected")
	}
}

// spec/wire.md section 2.1: the only customer ALPN is edgewire; a peer that
// offers a removed protocol, the rescue protocol or anything else fails
// the handshake and nothing is negotiated down.
func TestOnlyCustomerALPN(t *testing.T) {
	p := mustPair(t, pairOpts{})
	for name, c := range map[string]*Conn{"client": p.cli, "device": p.dev} {
		if got := c.TLS().NegotiatedProtocol; got != "edgewire" {
			t.Errorf("%s: alpn %q", name, got)
		}
	}
	for _, alpn := range []string{"edgewire/1", "edgewire/2", "edgewire-rescue/1", "admrl-rescue", "h3"} {
		q := newPair(t, pairOpts{cliMod: func(c *Config) { c.ALPN = alpn }, hsTimeout: 3 * time.Second})
		if q.cliErr == nil {
			t.Errorf("client offering %q connected", alpn)
		}
	}
	if _, err := Dial(context.Background(), Config{}); err == nil {
		t.Error("a config without alpn was accepted")
	}
}

func TestStreamsEchoAndDenied(t *testing.T) {
	p := mustPair(t, pairOpts{})
	go echoServer(p.dev)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := p.cli.OpenStream(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("hello"))
	b := make([]byte, 5)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hello" {
		t.Fatalf("echo %q %v", b, err)
	}
	c.Close()
	// "secret" is neither in the grant nor in the allow func.
	_, err = p.cli.OpenStream(ctx, "secret")
	var se *Error
	if !errors.As(err, &se) || se.Code != TargetDenied {
		t.Fatalf("want TARGET_DENIED, got %v", err)
	}
}

func TestGrantTargetOutsideAllowIsDenied(t *testing.T) {
	// Allow says yes but the device-side allow func is the single gate; check
	// the opposite: in grant but allow says no.
	p := mustPair(t, pairOpts{targets: []string{"echo", "x"}, allow: func(s string) bool { return s == "echo" }})
	go echoServer(p.dev)
	_, err := p.cli.OpenStream(context.Background(), "x")
	var se *Error
	if !errors.As(err, &se) || se.Code != TargetDenied {
		t.Fatalf("want TARGET_DENIED, got %v", err)
	}
}

func TestHundredsOfStreamOpens(t *testing.T) {
	p := mustPair(t, pairOpts{})
	go echoServer(p.dev)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const n = 1000
	start := time.Now()
	sem := make(chan struct{}, 64)
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		sem <- struct{}{}
		wg.Add(1)
		go func(i int) {
			defer func() { <-sem; wg.Done() }()
			c, err := p.cli.OpenStream(ctx, "echo")
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			msg := fmt.Sprintf("m%07d", i)
			c.Write([]byte(msg))
			b := make([]byte, len(msg))
			if _, err := io.ReadFull(c, b); err != nil || string(b) != msg {
				errs <- fmt.Errorf("echo %d: %q %v", i, b, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	el := time.Since(start)
	t.Logf("%d stream opens+echo in %v (%.0f/s)", n, el, n/el.Seconds())
	if st := p.cli.Stats(); st.TotalStreams != n {
		t.Fatalf("total streams %d", st.TotalStreams)
	}
}

func TestStreamLimit(t *testing.T) {
	p := mustPair(t, pairOpts{mod: func(g *grant.Grant) { g.Limits.Streams = 2 }})
	go echoServer(p.dev)
	ctx := context.Background()
	var open []net.Conn
	for i := 0; i < 2; i++ {
		c, err := p.cli.OpenStream(ctx, "echo")
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, c)
	}
	tctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if _, err := p.cli.OpenStream(tctx, "echo"); err == nil {
		t.Fatal("third concurrent stream opened despite limits.streams=2")
	}
	open[0].Close()
}

func TestFlows(t *testing.T) {
	p := mustPair(t, pairOpts{})
	go func() {
		for {
			r, err := p.dev.AcceptFlow(context.Background())
			if err != nil {
				return
			}
			f, err := r.Accept()
			if err != nil {
				return
			}
			go func() {
				for {
					b, err := f.Recv(context.Background())
					if err != nil {
						return
					}
					f.Send(append([]byte("re:"), b...))
				}
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var fs []Flow
	for i := 0; i < 3; i++ {
		f, err := p.cli.OpenFlow(ctx, "udp")
		if err != nil {
			t.Fatal(err)
		}
		fs = append(fs, f)
	}
	if fs[0].ID() == fs[1].ID() {
		t.Fatal("duplicate flow ids")
	}
	for round := 0; round < 20; round++ {
		for i, f := range fs {
			msg := fmt.Sprintf("f%d-%d", i, round)
			if err := f.Send([]byte(msg)); err != nil {
				t.Fatal(err)
			}
			got, err := f.Recv(ctx)
			if err != nil || string(got) != "re:"+msg {
				t.Fatalf("flow %d: %q %v", i, got, err)
			}
		}
	}
	if _, err := p.cli.OpenFlow(ctx, "nope"); err == nil {
		t.Fatal("flow to unknown target opened")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Code != TargetDenied {
			t.Fatalf("want TARGET_DENIED, got %v", err)
		}
	}
	fs[0].Close()
	if err := fs[0].Send([]byte("x")); err == nil {
		t.Fatal("send on closed flow")
	}
}

func TestVarint(t *testing.T) {
	for _, v := range []uint64{0, 63, 64, 16383, 16384, 1<<30 - 1, 1 << 30, 1<<62 - 1} {
		b := AppendVarint(nil, v)
		got, n, err := ReadVarint(append(b, 0xff))
		if err != nil || got != v || n != len(b) {
			t.Fatalf("%d: got %d n=%d err=%v", v, got, n, err)
		}
	}
	if _, _, err := ReadVarint([]byte{0xc0, 1}); err == nil {
		t.Fatal("short varint accepted")
	}
}

func TestPingAndStats(t *testing.T) {
	p := mustPair(t, pairOpts{})
	rtt, err := p.cli.Ping(context.Background())
	if err != nil || rtt <= 0 {
		t.Fatalf("ping %v %v", rtt, err)
	}
	time.Sleep(100 * time.Millisecond) // hello crosses
	if got := p.dev.Stats().PeerLib; got != LibVersion {
		t.Fatalf("peer lib %q", got)
	}
}

func TestRevokeNotifiesClient(t *testing.T) {
	p := mustPair(t, pairOpts{})
	p.dev.Revoke("access removed")
	var gotRevoked bool
	var closed Event
	timeout := time.After(5 * time.Second)
loop:
	for {
		select {
		case e, ok := <-p.cli.Events():
			if !ok {
				break loop
			}
			if e.Type == EventRevoked {
				gotRevoked = true
			}
			if e.Type == EventClosed {
				closed = e
			}
		case <-timeout:
			t.Fatal("no close")
		}
	}
	if !gotRevoked || closed.Code != Revoked {
		t.Fatalf("revoked=%v closed=%+v", gotRevoked, closed)
	}
}

func TestGrantExpiryClosesSession(t *testing.T) {
	env := testkit.NewEnv([]string{"echo"}, func(g *grant.Grant) { g.EXP = time.Now().Add(1500*time.Millisecond).Unix() + 1 })
	p := newPairEnv(t, env, pairOpts{})
	if p.cliErr != nil || p.devErr != nil {
		t.Fatal(p.cliErr, p.devErr)
	}
	select {
	case <-p.dev.Done():
	case <-time.After(6 * time.Second):
		t.Fatal("device session outlived grant")
	}
	select {
	case <-p.cli.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("client session outlived grant")
	}
}

// spec/grant.md section 4 and wire.md 6.4: a renewal extends the session; an
// unknown issuer is refused with a fixed reason that leaks nothing.
func TestRenewExtendsSession(t *testing.T) {
	env := testkit.NewEnv([]string{"echo"}, func(g *grant.Grant) { g.EXP = time.Now().Add(2*time.Second).Unix() + 1 })
	old := *env.Grant
	p := newPairEnv(t, env, pairOpts{})
	if p.cliErr != nil || p.devErr != nil {
		t.Fatal(p.cliErr, p.devErr)
	}
	renewed := old
	renewed.Rev = old.Rev + 1
	renewed.EXP = time.Now().Add(10 * time.Minute).Unix()
	sg, err := env.Issuer.Sign(&renewed)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.cli.RenewGrant(context.Background(), sg); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3500 * time.Millisecond)
	if _, err := p.cli.Ping(context.Background()); err != nil {
		t.Fatalf("session died despite renewal: %v", err)
	}
	// A successor signed by an unknown issuer is refused by the device with a
	// fixed reason: the verifier's text (it names the unknown kid) stays in
	// the device log.
	next := renewed
	next.Rev++
	bad := grant.NewIssuer(mustKey(t))
	sg3, _ := bad.Sign(&next)
	err = p.cli.RenewGrant(context.Background(), sg3)
	if err == nil {
		t.Fatal("renewal from unknown issuer accepted")
	}
	var se *Error
	if !errors.As(err, &se) || se.Code != GrantInvalid || strings.Contains(err.Error(), "kid") || !strings.Contains(err.Error(), "renewal denied") {
		t.Fatalf("renewal denial leaks detail or has the wrong code: %v", err)
	}
}

func mustKey(t *testing.T) *identity.Keypair {
	t.Helper()
	k, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// --- authentication failures ---

func TestAuthFailsWhenGrantBytesDiffer(t *testing.T) {
	env := testkit.NewEnv([]string{"echo"}, nil)
	other := *env.Grant
	other.Targets = []string{"echo", "more"}
	osg, err := env.Issuer.Sign(&other)
	if err != nil {
		t.Fatal(err)
	}
	p := newPairEnv(t, env, pairOpts{cliMod: func(c *Config) { c.Policy = grant.NewSessionPolicy(env.Trust, osg, nil) }, hsTimeout: 3 * time.Second})
	if p.cliErr == nil || p.devErr == nil {
		t.Fatalf("auth succeeded with differing grants: %v %v", p.cliErr, p.devErr)
	}
	var se *Error
	if !errors.As(p.devErr, &se) || se.Code != AuthFailed {
		t.Fatalf("device err %v, want AUTH_FAILED", p.devErr)
	}
}

func TestKeyMustMatchGrant(t *testing.T) {
	env := testkit.NewEnv([]string{"echo"}, nil)
	p := newPairEnv(t, env, pairOpts{cliMod: func(c *Config) { c.Key = mustKey(t) }, hsTimeout: time.Second})
	var se *Error
	if !errors.As(p.cliErr, &se) || se.Code != GrantInvalid {
		t.Fatalf("client with wrong key: %v", p.cliErr)
	}
	p2 := newPairEnv(t, env, pairOpts{devMod: func(c *Config) { c.Key = mustKey(t) }, hsTimeout: time.Second})
	if !errors.As(p2.devErr, &se) || se.Code != GrantInvalid {
		t.Fatalf("device with wrong key: %v", p2.devErr)
	}
}

// attacker runs a raw QUIC endpoint in place of the device and answers the
// client's control stream with whatever reply builds.
func attacker(t *testing.T, env *testkit.Env, dp path.PathConn, reply func(in identity.AuthInput, got identity.Auth) identity.Auth) {
	t.Helper()
	tc, rec, err := newTLS(true, ALPNStandard, nil)
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: dp}
	ln, err := tr.Listen(tc, &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); tr.Close() })
	go func() {
		q, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		s, err := q.AcceptStream(context.Background())
		if err != nil {
			return
		}
		var m Msg
		if ReadFrame(s, &m, maxCtrlMsg) != nil || m.Auth == nil {
			return
		}
		local, peer := rec.spki()
		ts := q.ConnectionState().TLS
		exp, _ := ts.ExportKeyingMaterial(identity.AuthExporterLabel, []byte(env.Grant.SID), identity.ExporterLen)
		in := identity.AuthInput{SID: env.Grant.SID, Grant: env.Signed.Grant, LocalSPKI: local, PeerSPKI: peer, Exporter: exp}
		a := reply(in, *m.Auth)
		WriteFrame(s, Msg{T: MsgAuth, Auth: &a})
		time.Sleep(2 * time.Second)
	}()
}

func dialAgainstAttacker(t *testing.T, reply func(in identity.AuthInput, got identity.Auth) identity.Auth) error {
	env := testkit.NewEnv([]string{"echo"}, nil)
	cp, dp := testkit.MemPair(t)
	attacker(t, env, dp, reply)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, err := Dial(ctx, Config{Key: env.ClientKey, Policy: grant.NewSessionPolicy(env.Trust, env.Signed, nil), ALPN: ALPNStandard, Path: cp, HandshakeTimeout: 4 * time.Second})
	if c != nil {
		c.Close(OK, "")
	}
	return err
}

func TestClientRejectsImpostorDevice(t *testing.T) {
	// The attacker signs a perfectly formed Auth with its own hybrid key.
	atk := mustKey(t)
	err := dialAgainstAttacker(t, func(in identity.AuthInput, _ identity.Auth) identity.Auth {
		in.Role = identity.RoleDevice
		a, _ := identity.BuildAuth(atk, in)
		return a
	})
	var se *Error
	if !errors.As(err, &se) || se.Code != AuthFailed {
		t.Fatalf("want AUTH_FAILED, got %v", err)
	}
}

func TestClientRejectsReflectedAuth(t *testing.T) {
	// Swapped roles: the attacker bounces the client's own Auth back, once
	// as-is and once with the role relabelled.
	for _, relabel := range []bool{false, true} {
		err := dialAgainstAttacker(t, func(_ identity.AuthInput, got identity.Auth) identity.Auth {
			if relabel {
				got.Role = identity.RoleDevice
			}
			return got
		})
		var se *Error
		if !errors.As(err, &se) || se.Code != AuthFailed {
			t.Fatalf("relabel=%v: want AUTH_FAILED, got %v", relabel, err)
		}
	}
}

func TestHandshakeTimeoutWithoutAuth(t *testing.T) {
	env := testkit.NewEnv([]string{"echo"}, nil)
	cp, dp := testkit.MemPair(t)
	// A bare QUIC client that completes TLS but never speaks on a stream.
	go func() {
		tc, _, _ := newTLS(false, ALPNStandard, nil)
		tr := &quic.Transport{Conn: cp}
		q, err := tr.Dial(context.Background(), path.VirtualRemote(), tc, &quic.Config{MaxIdleTimeout: 10 * time.Second, EnableDatagrams: true})
		if err == nil {
			time.Sleep(3 * time.Second)
			q.CloseWithError(0, "")
		}
	}()
	start := time.Now()
	_, err := Listen(context.Background(), Config{Key: env.DeviceKey, Policy: grant.NewSessionPolicy(env.Trust, env.Signed, nil), ALPN: ALPNStandard, Path: dp, HandshakeTimeout: time.Second})
	if err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("device waited too long or accepted a silent client: %v after %v", err, time.Since(start))
	}
}

// spec/wire.md section 9: the code table, including 13 and the stream codes.
func TestErrorCodes(t *testing.T) {
	want := map[ErrorCode]string{0: "OK", 1: "GRANT_INVALID", 2: "GRANT_EXPIRED", 3: "REVOKED", 4: "TARGET_DENIED", 5: "TARGET_UNREACHABLE",
		6: "LIMIT_EXCEEDED", 7: "NO_PATH", 8: "AUTH_FAILED", 9: "INTERNAL", 10: "BUSY", 11: "DISABLED", 12: "UNSUPPORTED",
		13: "RELIABILITY_UNSUPPORTED", 0x100: "DEADLINE_EXPIRED", 0x101: "MESSAGE_TOO_LARGE", 0x102: "SERVICE_CLOSED"}
	for c, name := range want {
		if c.String() != name {
			t.Errorf("%d is %q, want %q", uint16(c), c.String(), name)
		}
	}
	if ErrorCode(77).String() != "CODE_77" {
		t.Error(ErrorCode(77).String())
	}
	if RelUnsupported != 13 || DeadlineExpired != 0x100 || MessageTooLarge != 0x101 || ServiceClosed != 0x102 {
		t.Fatal("codes drifted from wire.md 9")
	}
}
