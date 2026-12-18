package edgewire

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/forward"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/server"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
)

// chainBackend is an httptest control plane plus loopback NATS and a real
// device (server.Accept) that answers open, renew and upgrade with grants
// signed by issuer and the optional in-band certificate.
type chainBackend struct {
	t      *testing.T
	url    string
	issuer *grant.Issuer
	device *identity.Keypair
	trust  *grant.TrustStore // the device's trust set
	nc     *nats.Conn
	nurl   string
	echo   forward.Targets

	mu    sync.Mutex
	cert  *trustchain.SignedObject // served with every grant
	exp   func(nbf int64) int64    // grant exp; nil = nbf + 900
	opens int
}

func newChainBackend(t *testing.T, issuer *grant.Issuer) *chainBackend {
	t.Helper()
	ns, err := natsserver.NewServer(&natsserver.Options{Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go ns.Start()
	if !ns.ReadyForConnections(10 * time.Second) {
		t.Fatal("nats not ready")
	}
	t.Cleanup(ns.Shutdown)
	nc, err := nats.Connect(ns.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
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
	dk, _ := identity.Generate()
	b := &chainBackend{t: t, issuer: issuer, device: dk, trust: grant.NewTrustStore(), nc: nc, nurl: ns.ClientURL(),
		echo: forward.Targets{"web": {ID: "web", Kind: forward.KindTCP, Address: ln.Addr().String()}, "other": {ID: "other", Kind: forward.KindTCP, Address: ln.Addr().String()}}}
	if err := b.trust.Add(issuer.KID, grant.ScopeStandard, issuer.Key.Public()); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(b.serve))
	t.Cleanup(srv.Close)
	b.url = srv.URL
	return b
}

func (b *chainBackend) mint(sid string, clientPub identity.PublicKey, targets []string, rev uint64) grant.SignedGrant {
	now := time.Now().Unix()
	exp := now + 900
	b.mu.Lock()
	if b.exp != nil {
		exp = b.exp(now - 60)
	}
	b.mu.Unlock()
	g := &grant.Grant{V: grant.Version, Rev: rev, Application: grant.ApplicationWorkloadForward, SID: sid, Org: tOrg, Dev: tDev, Principal: "user:one", Scope: grant.ScopeStandard,
		ClientPub: clientPub, DevicePub: b.device.Public(), Targets: grant.SortTargets(targets), ICEServers: []grant.ICEServer{}, Preset: grant.PresetDefault,
		Limits: grant.Limits{Streams: 256}, Liveness: grant.LivenessFast, NBF: now - 60, EXP: exp}
	sg, err := b.issuer.Sign(g)
	if err != nil {
		b.t.Error(err)
	}
	return sg
}

func (b *chainBackend) reply(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": data})
}

func (b *chainBackend) serve(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	cert := b.cert
	b.mu.Unlock()
	switch {
	case r.URL.Path == "/v1/edgewire/sessions" && r.Method == http.MethodPost:
		var req struct {
			Targets []string `json:"targets"`
			Pub     struct {
				Ed string `json:"ed25519"`
				ML string `json:"mldsa65"`
			} `json:"client_pub"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		pub, err := identity.ParseB64(req.Pub.Ed, req.Pub.ML)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		b.mu.Lock()
		b.opens++
		b.mu.Unlock()
		sid, _ := grant.NewSID()
		sg := b.mint(sid, pub, req.Targets, 1)
		sig, err := signal.NewNATS(b.nc, signal.SideDevice, tDev, sid)
		if err != nil {
			b.t.Error(err)
			return
		}
		answer := make(chan signal.ICEInfo, 1)
		go func() {
			s, err := server.Accept(context.Background(), sg, sig, b.echo, server.Options{Trust: b.trust, Key: b.device, DeviceID: tDev, IncludeLoopback: true,
				Answer: func(rep signal.OpenReply) error { answer <- rep.ICE; return nil }})
			if err == nil {
				b.t.Cleanup(func() { s.Close(0, "") })
			} else {
				close(answer)
			}
		}()
		ice, ok := <-answer
		if !ok {
			w.WriteHeader(504)
			return
		}
		b.reply(w, map[string]any{"session_id": sid, "device_id": tDev, "org_id": tOrg, "signed_grant": sg, "issuer_cert": cert, "device_ice": ice,
			"services": []signal.Service{{Name: req.Targets[0], Protocol: "tcp"}}, "nats_urls": []string{b.nurl}, "nats_jwt": "jwt", "inbox_prefix": "_INBOX.test"})
	case strings.HasSuffix(r.URL.Path, "/renew") || strings.HasSuffix(r.URL.Path, "/upgrade"):
		var req struct {
			Signed grant.SignedGrant `json:"signed_grant"`
			Add    []string          `json:"add_targets"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		old, err := b.trust.Verify(req.Signed)
		if err != nil {
			w.WriteHeader(403)
			return
		}
		targets := append(append([]string(nil), old.Targets...), req.Add...)
		next := b.mint(old.SID, old.ClientPub, targets, old.Rev+1)
		var services []signal.Service
		for _, a := range req.Add {
			services = append(services, signal.Service{Name: a, Protocol: "tcp"})
		}
		b.reply(w, map[string]any{"signed_grant": next, "issuer_cert": cert, "services": services, "expires_at": time.Now().Add(15 * time.Minute)})
	case r.Method == http.MethodDelete:
		b.reply(w, map[string]any{})
	default:
		w.WriteHeader(404)
	}
}

func (b *chainBackend) open(t *testing.T, trustJSON []byte, service string) (*Conn, *Client, error) {
	t.Helper()
	credEnv(t)
	clearTrustEnv(t)
	c := NewClient(ClientOptions{TrustJSON: trustJSON, IncludeLoopback: true})
	t.Cleanup(func() { c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := c.Open(ctx, Options{DeviceID: tDev, OrgID: tOrg, Service: service, Credential: "admrl_ew_test", APIURL: b.url})
	return conn, c, err
}

func echoOnce(t *testing.T, c *Conn) {
	t.Helper()
	if _, err := c.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("%q %v", buf, err)
	}
}

type chainKeys struct {
	root, root2, iss *identity.Keypair
}

func newChainKeys(t *testing.T) chainKeys {
	k := func() *identity.Keypair {
		x, err := identity.Generate()
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	return chainKeys{root: k(), root2: k(), iss: k()}
}

func rootFile(t *testing.T, roots ...*identity.Keypair) []byte {
	var es []grant.TrustEntry
	for _, r := range roots {
		e := grant.NewTrustEntry(grant.ScopeStandard, r.Public())
		e.Role = grant.RoleRoot
		es = append(es, e)
	}
	b, err := json.Marshal(es)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func issuerCert(t *testing.T, root, iss *identity.Keypair, scope string, nbf, exp int64) *trustchain.SignedObject {
	t.Helper()
	o, err := trustchain.SignCert(root, trustchain.IssuerCert{V: 1, KID: grant.KID(iss.Public()), Scope: scope, Pub: iss.Public(), Serial: 1, NBF: nbf, EXP: exp})
	if err != nil {
		t.Fatal(err)
	}
	return &o
}

// A root-only override plus in-band issuer_cert opens, renews and upgrades.
func TestChainRootOnlyOverrideOpensWithInBandCert(t *testing.T) {
	k := newChainKeys(t)
	b := newChainBackend(t, grant.NewIssuer(k.iss))
	now := time.Now().Unix()
	b.cert = issuerCert(t, k.root, k.iss, grant.ScopeStandard, now-60, now+86400)
	conn, c, err := b.open(t, rootFile(t, k.root), "web")
	if err != nil {
		t.Fatal(err)
	}
	echoOnce(t, conn)
	if id := conn.Identity(); !id.Verified || id.IssuerKID != b.issuer.KID {
		t.Fatalf("identity %+v", id)
	}
	// Upgrade (second service) verifies the in-band certificate again.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	other, err := c.Open(ctx, Options{DeviceID: tDev, OrgID: tOrg, Service: "other", Credential: "admrl_ew_test", APIURL: b.url})
	if err != nil {
		t.Fatal(err)
	}
	echoOnce(t, other)
	// Without the certificate the root-only client has no issuer key.
	b.mu.Lock()
	b.cert = nil
	b.mu.Unlock()
	if _, _, err := b.open(t, rootFile(t, k.root), "web"); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("no cert, root-only: %v", err)
	}
}

func TestChainInBandCertRejections(t *testing.T) {
	k := newChainKeys(t)
	other, _ := identity.Generate()
	// Certificates are minted from the clock at open time so the 31 s
	// margins are not eroded by fixture setup.
	for name, tc := range map[string]struct {
		cert func(now int64) *trustchain.SignedObject
		exp  func(now int64) int64
	}{
		"grant-exp-past-cert": {func(now int64) *trustchain.SignedObject {
			return issuerCert(t, k.root, k.iss, grant.ScopeStandard, now-60, now+600)
		}, func(now int64) int64 { return now + 601 }},
		"cert-expired-31s": {func(now int64) *trustchain.SignedObject {
			return issuerCert(t, k.root, k.iss, grant.ScopeStandard, now-3600, now-31)
		}, nil},
		"cert-not-yet-31s": {func(now int64) *trustchain.SignedObject {
			return issuerCert(t, k.root, k.iss, grant.ScopeStandard, now+32, now+86400)
		}, nil},
		"cert-for-other-key": {func(now int64) *trustchain.SignedObject {
			return issuerCert(t, k.root, other, grant.ScopeStandard, now-60, now+86400)
		}, nil},
		"cert-tampered": {func(now int64) *trustchain.SignedObject {
			c := issuerCert(t, k.root, k.iss, grant.ScopeStandard, now-60, now+86400)
			c.SigEd25519[0] ^= 1
			return c
		}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			b := newChainBackend(t, grant.NewIssuer(k.iss))
			now := time.Now().Unix()
			b.cert = tc.cert(now)
			if tc.exp != nil {
				b.exp = func(int64) int64 { return tc.exp(now) }
			}
			if _, _, err := b.open(t, rootFile(t, k.root), "web"); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("want auth_failed, got %v", err)
			}
		})
	}
}

// Today's shape: legacy-only trust, no issuer_cert, unchanged behaviour; and
// a certificate from an unknown root (no roots embedded yet) is ignored.
func TestChainLegacyOnlyUnchanged(t *testing.T) {
	k := newChainKeys(t)
	b := newChainBackend(t, grant.NewIssuer(k.iss))
	legacy, _ := json.Marshal([]grant.TrustEntry{grant.NewTrustEntry(grant.ScopeStandard, k.iss.Public())})
	conn, _, err := b.open(t, legacy, "web")
	if err != nil {
		t.Fatal(err)
	}
	echoOnce(t, conn)
	now := time.Now().Unix()
	b.cert = issuerCert(t, k.root, k.iss, grant.ScopeStandard, now-60, now+86400)
	conn, _, err = b.open(t, legacy, "web")
	if err != nil {
		t.Fatalf("legacy client with unknown-root cert: %v", err)
	}
	echoOnce(t, conn)
	// A rescue certificate in a customer context gives no trust.
	rescueRoot := grant.NewTrustEntry("rescue", k.root2.Public())
	rescueRoot.Role = grant.RoleRoot
	std := grant.NewTrustEntry(grant.ScopeStandard, k.root.Public())
	std.Role = grant.RoleRoot
	mixed, _ := json.Marshal([]grant.TrustEntry{std, rescueRoot})
	b.cert = issuerCert(t, k.root2, k.iss, "rescue", now-60, now+86400)
	if _, _, err := b.open(t, mixed, "web"); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("rescue cert trusted in customer context: %v", err)
	}
}

func TestChainTrustFilePrecedenceWithRoles(t *testing.T) {
	clearTrustEnv(t)
	k := newChainKeys(t)
	// Root-only explicit bytes are accepted and trust no issuer directly.
	ch, err := NewClient(ClientOptions{TrustJSON: rootFile(t, k.root)}).trustChain()
	if err != nil {
		t.Fatal(err)
	}
	if len(ch.Store().Entries()) != 0 || len(ch.Roots()) != 1 {
		t.Fatal("root-only file")
	}
	for name, raw := range map[string][]byte{
		"3 roots":      rootFile(t, k.root, k.root2, k.iss),
		"kid twice":    rootFile(t, k.root, k.root),
		"unknown role": []byte(strings.Replace(string(rootFile(t, k.root)), `"root"`, `"admin"`, 1)),
		"empty":        []byte(`[]`),
		"rescue-only":  []byte(strings.Replace(string(rootFile(t, k.root)), `"standard"`, `"rescue"`, 1)),
	} {
		if _, err := NewClient(ClientOptions{TrustJSON: raw}).trust(); !errors.Is(err, ErrAuthFailed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Embedded: roots require bounded legacy entries; rescue roots refused.
	legacy := grant.NewTrustEntry(grant.ScopeStandard, k.iss.Public())
	root := grant.NewTrustEntry(grant.ScopeStandard, k.root.Public())
	root.Role = grant.RoleRoot
	unbounded, _ := json.Marshal([]grant.TrustEntry{root, legacy})
	withEmbedded(t, unbounded)
	if _, err := NewClient(ClientOptions{}).trust(); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("embedded roots with unbounded legacy: %v", err)
	}
	legacy.NotAfter = time.Now().Add(24 * time.Hour).Unix()
	bounded, _ := json.Marshal([]grant.TrustEntry{root, legacy})
	withEmbedded(t, bounded)
	if _, err := NewClient(ClientOptions{}).trust(); err != nil {
		t.Fatalf("embedded roots with bounded legacy: %v", err)
	}
	rr := root
	rr.Scope, rr.KID = "rescue", grant.KID(k.root2.Public())
	rr.Ed25519, rr.MLDSA65 = k.root2.Public().B64()
	rescue, _ := json.Marshal([]grant.TrustEntry{root, rr, legacy})
	withEmbedded(t, rescue)
	if _, err := NewClient(ClientOptions{}).trust(); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("embedded rescue root: %v", err)
	}
}
