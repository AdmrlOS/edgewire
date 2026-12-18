package session

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/lanauth"
	"github.com/AdmrlOS/edgewire/internal/lancred"
	"github.com/AdmrlOS/edgewire/internal/lanpolicy"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/sessionpolicy"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
	"github.com/AdmrlOS/quic-go"
)

type lanFixture struct {
	env      *testkit.LANEnv
	ln       *LANListener
	sessions chan *Conn
	verified atomic.Int32
	deny     atomic.Value // error returned by the verifier, if set
}

func obj(o trustchain.SignedObject) lanauth.Object { return lanauth.Object(o) }

func newLANFixture(t *testing.T, extra map[string]Handler) *lanFixture {
	t.Helper()
	f := &lanFixture{env: testkit.NewLANEnv(time.Now(), 47740, "web"), sessions: make(chan *Conn, 4)}
	verify := func(_ context.Context, sid string, a *lanauth.LANAuth, _ net.Addr) (*LANAccept, error) {
		f.verified.Add(1)
		if e, _ := f.deny.Load().(error); e != nil {
			return nil, e
		}
		ic := trustchain.SignedObject(a.IC)
		cred, pub, err := lancred.VerifyCredential(f.env.Chain(), trustchain.SignedObject(*a.Cred), &ic, time.Now())
		if err != nil {
			return nil, &Error{GrantInvalid, err.Error()}
		}
		if err := cred.Admit(f.env.CertBody, 0, nil); err != nil {
			return nil, &Error{GrantInvalid, err.Error()}
		}
		return &LANAccept{Policy: lanpolicy.New(sid, cred, a.Cred.Body, a.Cred.KID, pub, f.env.DeviceKey.Public()),
			Cert: obj(f.env.Cert), IC: obj(f.env.Issuer.IC),
			Services: func(target string) (string, bool) { return ProtoTCP, target == "web" }}, nil
	}
	handlers := map[string]Handler{ALPNLAN: LANHandler(LANServeConfig{Key: f.env.DeviceKey, VerifyCredential: verify, OnSession: func(c *Conn) { f.sessions <- c }})}
	for k, v := range extra {
		handlers[k] = v
	}
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f.ln, err = ListenLAN(context.Background(), LANListenConfig{Conn: uc, Handlers: handlers})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.ln.Close() })
	return f
}

func (f *lanFixture) clientConfig(t *testing.T, p path.PathConn) Config {
	t.Helper()
	pol := lanpolicy.New("", f.env.CredBody, f.env.Cred.Body, f.env.Cred.KID, f.env.Issuer.Key.Public(), identity.PublicKey{})
	return Config{Key: f.env.HolderKey, Policy: pol, ALPN: ALPNLAN, AuthMode: AuthLAN, Path: p, HandshakeTimeout: 5 * time.Second,
		LAN: &LANClient{Cred: obj(f.env.Cred), IC: obj(f.env.Issuer.IC), VerifyDevice: func(sid string, a *lanauth.LANAuth) (identity.PublicKey, error) {
			ic := trustchain.SignedObject(a.IC)
			c, err := lancred.VerifyDeviceCert(f.env.Chain(), trustchain.SignedObject(*a.Cert), &ic, time.Now())
			if err != nil {
				return identity.PublicKey{}, err
			}
			if c.Dev != testkit.Dev || c.Org != f.env.CredBody.Org {
				return identity.PublicKey{}, errors.New("wrong device")
			}
			return c.DevicePub, nil
		}}}
}

func (f *lanFixture) dial(t *testing.T) (*Conn, error) {
	t.Helper()
	p, err := path.DialUDP(context.Background(), f.ln.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return Dial(ctx, f.clientConfig(t, p))
}

func TestLANLoopbackSession(t *testing.T) {
	f := newLANFixture(t, nil)
	c, err := f.dial(t)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(OK, "")
	var d *Conn
	select {
	case d = <-f.sessions:
	case <-time.After(5 * time.Second):
		t.Fatal("device session missing")
	}
	defer d.Close(OK, "")
	go func() {
		s, _, err := d.AcceptStream(context.Background())
		if err == nil {
			_, _ = io.Copy(s, s)
			s.Close()
		}
	}()
	if c.TLS().NegotiatedProtocol != ALPNLAN || d.TLS().NegotiatedProtocol != ALPNLAN {
		t.Fatal("alpn")
	}
	ci, di := c.Identity(), d.Identity()
	if ci.SID == "" || ci.SID[:3] != "lw_" || ci.SID != di.SID || !ci.Device.Equal(f.env.DeviceKey.Public()) || !di.Client.Equal(f.env.HolderKey.Public()) {
		t.Fatalf("identity %q %q", ci.SID, di.SID)
	}
	if c.Path().Kind != path.Direct || d.Path().Kind != path.Direct {
		t.Fatal("path kind")
	}
	s, err := c.OpenStream(context.Background(), "web")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("lan")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if _, err := io.ReadFull(s, buf); err != nil || string(buf) != "lan" {
		t.Fatalf("%q %v", buf, err)
	}
	if _, err := c.OpenStream(context.Background(), "other"); err == nil {
		t.Fatal("target outside the credential opened")
	}
	// No renewal on LAN: the device answers UNSUPPORTED.
	if err := c.RenewGrant(context.Background(), sessionpolicy.Credential{KID: f.env.Cred.KID, Grant: f.env.Cred.Body, SigEd: f.env.Cred.SigEd25519, SigMLDSA: f.env.Cred.SigMLDSA65}); err == nil {
		t.Fatal("renewal accepted")
	}
}

func TestLANDeviceRefusalSendsNothing(t *testing.T) {
	f := newLANFixture(t, nil)
	f.deny.Store(error(&Error{Revoked, "revoked"}))
	_, err := f.dial(t)
	var se *Error
	if !errors.As(err, &se) || se.Code != Revoked {
		t.Fatalf("got %v", err)
	}
}

func TestLANWrongHolderKeyRefused(t *testing.T) {
	f := newLANFixture(t, nil)
	p, err := path.DialUDP(context.Background(), f.ln.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.clientConfig(t, p)
	other, _ := identity.Generate()
	cr := *f.env.CredBody
	cr.HolderPub = other.Public()
	cfg.Key = other
	cfg.Policy = lanpolicy.New("", &cr, f.env.Cred.Body, f.env.Cred.KID, f.env.Issuer.Key.Public(), identity.PublicKey{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := Dial(ctx, cfg); err == nil {
		t.Fatal("a key other than holder_pub authenticated")
	}
}

func TestLANALPNDemux(t *testing.T) {
	got := make(chan string, 1)
	f := newLANFixture(t, map[string]Handler{"test-other": func(_ context.Context, in *Incoming) {
		got <- in.ALPN
		in.Failed()
		_ = in.Conn.CloseWithError(0, "")
	}})
	tc, _, _ := newTLS(false, "test-other", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	q, err := quic.DialAddr(ctx, f.ln.Addr().String(), tc, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer q.CloseWithError(0, "")
	select {
	case a := <-got:
		if a != "test-other" {
			t.Fatal(a)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("other handler not called")
	}
	// Neither ALPN offered: the handshake fails.
	bad, _, _ := newTLS(false, ALPNStandard, nil)
	if _, err := quic.DialAddr(ctx, f.ln.Addr().String(), bad, &quic.Config{}); err == nil {
		t.Fatal("edgewire ALPN accepted on the LAN listener")
	}
	// A removed handler stops being offered.
	f.ln.SetHandlers(map[string]Handler{ALPNLAN: func(context.Context, *Incoming) {}})
	if _, err := quic.DialAddr(ctx, f.ln.Addr().String(), tc, &quic.Config{}); err == nil {
		t.Fatal("disabled ALPN still offered")
	}
}

func TestLANPreAuthCaps(t *testing.T) {
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ListenLAN(context.Background(), LANListenConfig{Conn: uc, MaxPreAuth: 2, PerSource: 3, Handlers: map[string]Handler{"test-hold": func(ctx context.Context, in *Incoming) { <-ctx.Done() }}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tc, _, _ := newTLS(false, "test-hold", nil)
	dial := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		q, err := quic.DialAddr(ctx, ln.Addr().String(), tc, &quic.Config{HandshakeIdleTimeout: time.Second})
		if err == nil {
			t.Cleanup(func() { q.CloseWithError(0, "") })
		}
		return err
	}
	for i := 0; i < 2; i++ {
		if err := dial(); err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
	}
	if err := dial(); err == nil {
		t.Fatal("third pending connection admitted past MaxPreAuth")
	}
}
