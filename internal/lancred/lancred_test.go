package lancred_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/lancred"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
)

func TestIssuerRefusesExpPastCertificate(t *testing.T) {
	e := testkit.NewLANEnv(time.Now(), 47740)
	c := *e.CredBody
	c.EXP = e.Issuer.Cert.EXP + 1
	c.NBF = c.EXP - 86400
	if _, err := e.Issuer.SignCred(c); !errors.Is(err, lancred.ErrBounds) {
		t.Fatalf("cred past IC.exp signed: %v", err)
	}
	d := *e.CertBody
	d.EXP = e.Issuer.Cert.EXP + 1
	d.NBF = d.EXP - 86400
	if _, err := e.Issuer.SignCert(d); !errors.Is(err, lancred.ErrBounds) {
		t.Fatalf("cert past IC.exp signed: %v", err)
	}
	c.EXP = e.Issuer.Cert.EXP
	if _, err := e.Issuer.SignCred(c); err != nil {
		t.Fatalf("cred at IC.exp: %v", err)
	}
}

func TestVerifyAcceptsCarriedAndInstalled(t *testing.T) {
	now := time.Now()
	e := testkit.NewLANEnv(now, 47740)
	ic := e.Issuer.IC
	if _, _, err := lancred.VerifyCredential(e.Chain(), e.Cred, &ic, now); err != nil {
		t.Fatal(err)
	}
	if _, err := lancred.VerifyDeviceCert(e.Chain(), e.Cert, &ic, now); err != nil {
		t.Fatal(err)
	}
	// Without a carried certificate nothing is trusted...
	if _, _, err := lancred.VerifyCredential(e.Chain(), e.Cred, nil, now); !errors.Is(err, lancred.ErrUntrusted) {
		t.Fatalf("uncarried: %v", err)
	}
	// ...until it is installed.
	ch := e.Chain()
	if _, err := ch.InstallCert(ic, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := lancred.VerifyCredential(ch, e.Cred, nil, now); err != nil {
		t.Fatal(err)
	}
	// A carried certificate for another kid is refused.
	other, _ := identity.Generate()
	oc, _ := trustchain.SignCert(e.Root, trustchain.IssuerCert{V: 1, KID: grant.KID(other.Public()), Scope: "standard", Pub: other.Public(), Serial: 9, NBF: now.Unix() - 60, EXP: now.Unix() + 86400})
	if _, _, err := lancred.VerifyCredential(e.Chain(), e.Cred, &oc, now); !errors.Is(err, lancred.ErrUntrusted) {
		t.Fatalf("foreign ic: %v", err)
	}
}

func TestLegacyIssuerRefused(t *testing.T) {
	now := time.Now()
	e := testkit.NewLANEnv(now, 47740)
	b, _ := json.Marshal([]grant.TrustEntry{grant.NewTrustEntry("standard", e.Issuer.Key.Public())})
	cfg, err := grant.ParseTrustConfig(b)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := trustchain.New(cfg, trustchain.Options{Scopes: []string{"standard"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := lancred.VerifyCredential(ch, e.Cred, nil, now); !errors.Is(err, lancred.ErrUntrusted) {
		t.Fatalf("legacy entry accepted: %v", err)
	}
	// The entry is present (grants still use it), only not for LAN objects.
	if k, ok := ch.Store().Lookup(grant.KID(e.Issuer.Key.Public())); !ok || k.Certified {
		t.Fatal("legacy entry missing or certified")
	}
}

func TestRevokedIssuerKid(t *testing.T) {
	now := time.Now()
	e := testkit.NewLANEnv(now, 47740)
	ch := e.Chain()
	ic := e.Issuer.IC
	if _, err := ch.InstallCert(ic, now); err != nil {
		t.Fatal(err)
	}
	l, err := trustchain.SignList(e.Root, trustchain.RevocationList{V: 1, Scope: "standard", Seq: 1, IssuedAt: now.Unix() - 10, EXP: now.Unix() + 86400,
		Revoked: []trustchain.Revoked{{KID: e.Issuer.Cert.KID, Until: now.Unix() + 86400}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.AcceptList(l, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := lancred.VerifyCredential(ch, e.Cred, &ic, now); !errors.Is(err, lancred.ErrRevoked) {
		t.Fatalf("carried: %v", err)
	}
	if _, err := lancred.VerifyDeviceCert(ch, e.Cert, nil, now); err == nil {
		t.Fatal("installed revoked kid accepted")
	}
}

func TestIssuerCertExpiryEndsObjects(t *testing.T) {
	now := time.Now()
	e := testkit.NewLANEnv(now, 47740)
	ic := e.Issuer.IC
	later := time.Unix(e.Issuer.Cert.EXP+31, 0)
	if _, err := lancred.VerifyDeviceCert(e.Chain(), e.Cert, &ic, later); err == nil {
		t.Fatal("accepted after IC.exp")
	}
}

func TestAdmit(t *testing.T) {
	now := time.Now()
	e := testkit.NewLANEnv(now, 47740)
	c := e.CredBody
	if err := c.Admit(e.CertBody, c.NBF, nil); err != nil {
		t.Fatalf("min_nbf == nbf: %v", err)
	}
	if err := c.Admit(e.CertBody, c.NBF+1, nil); !errors.Is(err, lancred.ErrRevoked) {
		t.Fatalf("min_nbf: %v", err)
	}
	if err := c.Admit(e.CertBody, 0, func(id string) bool { return id == c.ID }); !errors.Is(err, lancred.ErrRevoked) {
		t.Fatalf("revoked id: %v", err)
	}
	fleet := *c
	fleet.Devs, fleet.Fleets = nil, []string{testkit.Fleet}
	if err := fleet.Admit(e.CertBody, 0, nil); err != nil {
		t.Fatalf("fleet: %v", err)
	}
	nofleet := *e.CertBody
	nofleet.Fleet = ""
	if err := fleet.Admit(&nofleet, 0, nil); !errors.Is(err, lancred.ErrScope) {
		t.Fatalf("empty fleet matched: %v", err)
	}
	if lancred.Code(lancred.ErrExpired) != 2 || lancred.Code(lancred.ErrRevoked) != 3 || lancred.Code(lancred.ErrScope) != 1 {
		t.Fatal("codes")
	}
}

func TestStrictDecode(t *testing.T) {
	e := testkit.NewLANEnv(time.Now(), 47740)
	if _, err := lancred.DecodeCredential(e.Cert.Body); !errors.Is(err, lancred.ErrMalformed) {
		t.Fatal("certificate decoded as credential")
	}
	if _, err := lancred.DecodeDeviceCert(e.Cred.Body); !errors.Is(err, lancred.ErrMalformed) {
		t.Fatal("credential decoded as certificate")
	}
	enc, _ := e.Cred.Encode()
	o, err := lancred.DecodeSigned(enc)
	if err != nil || !lancred.BodyEqual(o, e.Cred) {
		t.Fatal(err)
	}
}
