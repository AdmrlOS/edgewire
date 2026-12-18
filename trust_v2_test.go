package edgewire

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/lancred"
	"github.com/AdmrlOS/edgewire/internal/sigalg"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
)

// toV2 re-signs a version 1 root-signed object as version 2 (test-only
// minting): the root's Ed25519 and ML-DSA-65 signatures as tagged entries,
// plus extra.
func toV2(t *testing.T, root *identity.Keypair, o trustchain.SignedObject, extra ...sigalg.Sig) *trustchain.SignedObject {
	t.Helper()
	sig, err := root.Sign(append([]byte(trustchain.DomainCert), o.Body...))
	if err != nil {
		t.Fatal(err)
	}
	return &trustchain.SignedObject{KID: o.KID, Body: o.Body, Sigs: append([]sigalg.Sig{
		{Alg: sigalg.Ed25519, KID: o.KID, Sig: sig.Ed25519}, {Alg: sigalg.MLDSA65, KID: o.KID, Sig: sig.MLDSA65}}, extra...)}
}

// A version 2 issuer_cert in the session response (JSON) verifies through
// the public Open path, and a root entry with keys refuses version 1.
func TestVersion2InBandCert(t *testing.T) {
	k := newChainKeys(t)
	ml87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	re := grant.NewTrustEntry(grant.ScopeStandard, k.root.Public())
	re.Role, re.Keys = grant.RoleRoot, []grant.TrustKey{{Alg: sigalg.MLDSA87, Key: base64.URLEncoding.EncodeToString(ml87.PublicKey().Bytes())}}
	trust, _ := json.Marshal([]grant.TrustEntry{re})
	now := time.Now().Unix()
	v1 := issuerCert(t, k.root, k.iss, grant.ScopeStandard, now-60, now+86400)
	ml87Sig, err := ml87.Sign(nil, append([]byte(trustchain.DomainCert), v1.Body...), nil)
	if err != nil {
		t.Fatal(err)
	}
	full := toV2(t, k.root, *v1, sigalg.Sig{Alg: sigalg.MLDSA87, KID: v1.KID, Sig: ml87Sig})

	b := newChainBackend(t, grant.NewIssuer(k.iss))
	b.cert = full
	conn, _, err := b.open(t, trust, "web")
	if err != nil {
		t.Fatal(err)
	}
	echoOnce(t, conn)
	for name, cert := range map[string]*trustchain.SignedObject{"v1": v1, "v2 without ML-DSA-87": toV2(t, k.root, *v1)} {
		b.mu.Lock()
		b.cert = cert
		b.mu.Unlock()
		if _, _, err := b.open(t, trust, "web"); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("%s: want auth_failed, got %v", name, err)
		}
	}
}

// A version 2 issuer certificate larger than the old 32 KiB LAN Auth frame
// travels in both LAN Auth messages and through the LAN store file.
func TestLANVersion2IssuerCert(t *testing.T) {
	cp := newFakeCP(t, "403")
	credEnv(t)
	clearTrustEnv(t)
	d := newLANDevice(t)
	d.reissue(t)
	// An ignored signature (another kid) makes the frame exceed 32 KiB.
	d.env.Issuer.IC = *toV2(t, d.env.Root, d.env.Issuer.IC, sigalg.Sig{Alg: "X", KID: "pad", Sig: make([]byte, 40<<10)})
	dir := t.TempDir()
	d.install(t, dir, cp.srv.URL)
	c := NewClient(ClientOptions{TrustJSON: d.env.TrustJSON, LANDir: dir, IncludeLoopback: true})
	c.resolveLAN = func(context.Context, *lancred.DeviceCert) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	t.Cleanup(func() { c.Close() })
	lc := &lanCase{d: d, dir: dir, client: c, api: cp.srv.URL}
	conn, err := lc.open(t, LANOnly)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echoOnce(t, conn)
	if d.sessions.Load() != 1 {
		t.Fatalf("sessions %d", d.sessions.Load())
	}
}
