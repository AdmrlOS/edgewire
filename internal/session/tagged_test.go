package session

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/lanauth"
	"github.com/AdmrlOS/edgewire/internal/lancred"
	"github.com/AdmrlOS/edgewire/internal/lanpolicy"
	"github.com/AdmrlOS/edgewire/internal/sigalg"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
)

func pingEcho(t *testing.T, c *Conn) {
	t.Helper()
	s, err := c.OpenStream(context.Background(), "echo")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err := io.ReadFull(s, b); err != nil || string(b) != "ping" {
		t.Fatalf("echo %q %v", b, err)
	}
}

// A grant version 5 session: an ML-DSA-87 device (Auth version 2) with an
// ML-DSA-65 client (Auth version 1), and both ML-DSA-87.
func TestSessionWithMLDSA87Keys(t *testing.T) {
	for _, c := range [][2]string{{sigalg.MLDSA65, sigalg.MLDSA87}, {sigalg.MLDSA87, sigalg.MLDSA87}, {sigalg.MLDSA87, sigalg.MLDSA65}} {
		env := testkit.NewEnvAlg(c[0], c[1], []string{"echo"}, nil)
		if env.Grant.V != grant.VersionTagged {
			t.Fatalf("grant version %d", env.Grant.V)
		}
		p := newPairEnv(t, env, pairOpts{targets: []string{"echo"}})
		if p.cliErr != nil || p.devErr != nil {
			t.Fatalf("%v: client=%v device=%v", c, p.cliErr, p.devErr)
		}
		go echoServer(p.dev)
		pingEcho(t, p.cli)
		id := p.cli.Identity()
		if !id.Verified || !id.Device.Equal(env.DeviceKey.Public()) || id.Device.Alg() != c[1] || !id.Client.Equal(env.ClientKey.Public()) {
			t.Fatalf("%v: identity", c)
		}
	}
}

// A device holding another ML-DSA-87 key than the grant names fails Auth.
func TestSessionWrongMLDSA87DeviceKey(t *testing.T) {
	env := testkit.NewEnvAlg(sigalg.MLDSA65, sigalg.MLDSA87, []string{"echo"}, nil)
	other, _ := identity.GenerateAlg(sigalg.MLDSA87)
	p := newPairEnv(t, env, pairOpts{targets: []string{"echo"}, hsTimeout: 3 * time.Second, devMod: func(c *Config) { c.Key = other }})
	if p.cliErr == nil && p.devErr == nil {
		t.Fatal("session with the wrong device key")
	}
}

// LAN session with an ML-DSA-87 device (certificate v2, LANAuth v2) and an
// ML-DSA-87 holder (credential v2, LANAuth v2).
func TestLANSessionWithMLDSA87Keys(t *testing.T) {
	f := &lanFixture{env: testkit.NewLANEnvAlg(time.Now(), 47740, sigalg.MLDSA87, sigalg.MLDSA87, "web"), sessions: make(chan *Conn, 4)}
	if f.env.CertBody.V != lancred.VersionTagged || f.env.CredBody.V != lancred.VersionTagged {
		t.Fatal("version 2 bodies expected")
	}
	verify := func(_ context.Context, sid string, a *lanauth.LANAuth, _ net.Addr) (*LANAccept, error) {
		ic := trustchain.SignedObject(a.IC)
		cred, pub, err := lancred.VerifyCredential(f.env.Chain(), trustchain.SignedObject(*a.Cred), &ic, time.Now())
		if err != nil {
			return nil, &Error{GrantInvalid, err.Error()}
		}
		return &LANAccept{Policy: lanpolicy.New(sid, cred, a.Cred.Body, a.Cred.KID, pub, f.env.DeviceKey.Public()),
			Cert: obj(f.env.Cert), IC: obj(f.env.Issuer.IC),
			Services: func(target string) (string, bool) { return ProtoTCP, target == "web" }}, nil
	}
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f.ln, err = ListenLAN(context.Background(), LANListenConfig{Conn: uc, Handlers: map[string]Handler{
		ALPNLAN: LANHandler(LANServeConfig{Key: f.env.DeviceKey, VerifyCredential: verify, OnSession: func(c *Conn) { f.sessions <- c }})}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.ln.Close() })
	c, err := f.dial(t)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(OK, "")
	select {
	case d := <-f.sessions:
		defer d.Close(OK, "")
		if !d.Identity().Client.Equal(f.env.HolderKey.Public()) {
			t.Fatal("device sees another holder")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("device session missing")
	}
	if id := c.Identity(); !id.Device.Equal(f.env.DeviceKey.Public()) || id.Device.Alg() != sigalg.MLDSA87 {
		t.Fatal("client sees another device")
	}
}
