package trustchain

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/wirecodec"
)

const t0 = int64(1800000000)

func key(t testing.TB, b byte) *identity.Keypair {
	k, err := identity.FromSeeds(bytes.Repeat([]byte{b}, 32), bytes.Repeat([]byte{b + 1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func entry(scope, role string, k *identity.Keypair) grant.TrustEntry {
	e := grant.NewTrustEntry(scope, k.Public())
	e.Role = role
	return e
}

func cert(t testing.TB, root, iss *identity.Keypair, scope string, serial uint64, nbf, exp int64) SignedObject {
	t.Helper()
	o, err := SignCert(root, IssuerCert{V: 1, KID: grant.KID(iss.Public()), Scope: scope, Pub: iss.Public(), Serial: serial, NBF: nbf, EXP: exp})
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func list(t testing.TB, root *identity.Keypair, scope string, seq uint64, issued int64, kids ...string) SignedObject {
	t.Helper()
	l := RevocationList{V: 1, Scope: scope, Seq: seq, IssuedAt: issued, EXP: issued + 86400}
	for _, k := range kids {
		l.Revoked = append(l.Revoked, Revoked{KID: k, Until: issued + 7776000})
	}
	o, err := SignList(root, l)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

type fixture struct {
	root, root2, rescue, iss, iss2 *identity.Keypair
	chain                          *Chain
}

func newFixture(t testing.TB, scopes []string) *fixture {
	f := &fixture{root: key(t, 0x41), root2: key(t, 0x43), rescue: key(t, 0x45), iss: key(t, 0x51), iss2: key(t, 0x53)}
	cfg := grant.TrustConfig{Roots: []grant.TrustEntry{entry("standard", "root", f.root), entry("standard", "root", f.root2), entry("rescue", "root", f.rescue)}}
	var err error
	f.chain, err = New(cfg, Options{Scopes: scopes, Now: func() time.Time { return time.Unix(t0, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func at(s int64) time.Time { return time.Unix(s, 0) }

func TestCertVerificationRules(t *testing.T) {
	f := newFixture(t, []string{"standard"})
	good := cert(t, f.root, f.iss, "standard", 1, t0-60, t0+86400)
	if _, err := f.chain.VerifyCert(good, at(t0)); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.chain.Store().Entries()[grant.KID(f.iss.Public())]; ok {
		t.Fatal("VerifyCert installed")
	}
	issuerSigned := cert(t, f.iss2, f.iss, "standard", 1, t0, t0+60)
	wrongDomain := good
	sig, _ := f.root.Sign(append([]byte(grant.Domain), good.Body...))
	wrongDomain.SigEd25519, wrongDomain.SigMLDSA65 = sig.Ed25519, sig.MLDSA65
	rescueCert := cert(t, f.rescue, f.iss, "rescue", 1, t0, t0+60)
	body, _ := wirecodec.Marshal(IssuerCert{V: 1, KID: grant.KID(f.iss.Public()), Scope: "rescue", Pub: f.iss.Public(), Serial: 1, NBF: t0, EXP: t0 + 60})
	scopeMismatch, _ := sign(f.root, DomainCert, body)
	body, _ = wirecodec.Marshal(IssuerCert{V: 1, KID: grant.KID(f.iss.Public()), Scope: "standard", Pub: f.iss.Public(), Serial: 1, NBF: t0, EXP: t0 + MaxCert("standard") + 1})
	tooLong, _ := sign(f.root, DomainCert, body)
	body, _ = wirecodec.Marshal(IssuerCert{V: 1, KID: "0000000000000000", Scope: "standard", Pub: f.iss.Public(), Serial: 1, NBF: t0, EXP: t0 + 60})
	badKID, _ := sign(f.root, DomainCert, body)
	body, _ = wirecodec.Marshal(IssuerCert{V: 1, KID: grant.KID(f.root2.Public()), Scope: "standard", Pub: f.root2.Public(), Serial: 1, NBF: t0, EXP: t0 + 60})
	rootKID, _ := sign(f.root, DomainCert, body)
	body, _ = wirecodec.Marshal(IssuerCert{V: 1, KID: grant.KID(f.iss.Public()), Scope: "standard", Pub: f.iss.Public(), Serial: 0, NBF: t0, EXP: t0 + 60})
	serial0, _ := sign(f.root, DomainCert, body)
	var m map[string]any
	wirecodec.Unmarshal(good.Body, &m)
	m["extra"] = 1
	body, _ = wirecodec.Marshal(m)
	unknown, _ := sign(f.root, DomainCert, body)
	dup := append([]byte{good.Body[0] + 1}, good.Body[1:]...)
	dup = append(dup, 0x61, 'v', 0x01) // a second "v"
	dupKey, _ := sign(f.root, DomainCert, dup)
	big := good
	big.SigMLDSA65 = make([]byte, MaxObjectBytes)

	for name, tc := range map[string]struct {
		o    SignedObject
		now  int64
		want error
	}{
		"issuer-signed":   {issuerSigned, t0, ErrUnknownSigner},
		"grant-domain":    {wrongDomain, t0, ErrSignature},
		"rescue-customer": {rescueCert, t0, ErrScopeExcluded},
		"scope-mismatch":  {scopeMismatch, t0, ErrBounds},
		"maxcert+1":       {tooLong, t0, ErrBounds},
		"kid-mismatch":    {badKID, t0, ErrBounds},
		"serial-0":        {serial0, t0, ErrBounds},
		"root-kid":        {rootKID, t0, ErrRootKID},
		"unknown-key":     {unknown, t0, ErrMalformed},
		"duplicate-key":   {dupKey, t0, ErrMalformed},
		"oversize":        {big, t0, ErrMalformed},
		"expired-31s":     {good, t0 + 86400 + 30, ErrExpired},
		"not-yet-31s":     {good, t0 - 60 - 31, ErrNotYetValid},
	} {
		if _, err := f.chain.VerifyCert(tc.o, at(tc.now)); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v want %v", name, err, tc.want)
		}
	}
	// Edges accepted: exactly 30 s before nbf and 29 s past exp.
	for _, now := range []int64{t0 - 90, t0 + 86400 + 29} {
		if _, err := f.chain.VerifyCert(good, at(now)); err != nil {
			t.Errorf("skew edge %d: %v", now-t0, err)
		}
	}
	// The internal context accepts the rescue certificate.
	all := newFixture(t, nil)
	if _, err := all.chain.VerifyCert(rescueCert, at(t0)); err != nil {
		t.Fatal(err)
	}
}

func TestInstallMergeAndGrantBounds(t *testing.T) {
	f := newFixture(t, []string{"standard"})
	kid := grant.KID(f.iss.Public())
	if _, err := f.chain.InstallCert(cert(t, f.root, f.iss, "standard", 1, t0-60, t0+600), at(t0)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.chain.InstallCert(cert(t, f.root2, f.iss, "standard", 2, t0-60, t0+400), at(t0)); err != nil {
		t.Fatal(err)
	}
	e := f.chain.Store().Entries()[kid]
	if !e.Certified || e.NotAfter != t0+600 || e.NotBefore != t0-60 {
		t.Fatalf("merge kept %+v", e)
	}
	iss := grant.NewIssuer(f.iss)
	g := &grant.Grant{V: grant.Version, Rev: 1, Application: grant.ApplicationWorkloadForward, SID: "ew_00112233445566778899", Org: "11111111-1111-4111-8111-111111111111",
		Dev: "22222222-2222-4222-8222-222222222222", Principal: "user:a", Scope: "standard", ClientPub: f.iss2.Public(), DevicePub: f.iss2.Public(),
		Targets: []string{"web"}, ICEServers: []grant.ICEServer{}, Preset: grant.PresetDefault, Limits: grant.Limits{Streams: 1}, Liveness: grant.LivenessFast, NBF: t0 - 10, EXP: t0 + 600}
	sg, err := iss.Sign(g)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.chain.Store().Verify(sg); err != nil {
		t.Fatalf("grant at cert exp: %v", err)
	}
	g.EXP = t0 + 601
	sg, _ = iss.Sign(g)
	if _, err := f.chain.Store().Verify(sg); !errors.Is(err, grant.ErrInvalid) {
		t.Fatalf("grant past cert exp: %v", err)
	}
	// A root key never verifies a grant (roots are not in the store).
	rg := *g
	rg.EXP = t0 + 600
	rs, _ := grant.NewIssuer(f.root).Sign(&rg)
	if _, err := f.chain.Store().Verify(rs); !errors.Is(err, grant.ErrUnknown) {
		t.Fatalf("root-signed grant: %v", err)
	}
	// Outside the entry window the key is unusable.
	f.chain.Store().Now = func() time.Time { return at(t0 + 600 + 30) }
	g.EXP = t0 + 600
	if _, err := f.chain.Store().Verify(sg); err == nil {
		t.Fatal("expired entry used")
	}
	// Collision: same kid in the store with another key is impossible to
	// forge (kid is derived), so only the store-level check exists.
	other := key(t, 0x61)
	if err := f.chain.Store().AddBounded(kid, "standard", other.Public(), 0, 0, false); err == nil {
		t.Fatal("kid/key mismatch accepted")
	}
}

func TestRevocation(t *testing.T) {
	f := newFixture(t, []string{"standard"})
	kid := grant.KID(f.iss.Public())
	c := cert(t, f.root, f.iss, "standard", 1, t0-60, t0+86400)
	if _, err := f.chain.InstallCert(c, at(t0)); err != nil {
		t.Fatal(err)
	}
	l1 := list(t, f.root, "standard", 2, t0, kid, grant.KID(f.iss2.Public()))
	if err := f.chain.AcceptList(l1, at(t0)); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.chain.Store().Entries()[kid]; ok {
		t.Fatal("revoked kid still trusted")
	}
	if _, err := f.chain.InstallCert(cert(t, f.root, f.iss, "standard", 3, t0, t0+86400), at(t0)); !errors.Is(err, ErrRevoked) {
		t.Fatalf("re-certified revoked kid: %v", err)
	}
	if err := f.chain.AcceptList(l1, at(t0+1)); err != nil {
		t.Fatalf("same list again: %v", err)
	}
	for name, tc := range map[string]struct {
		o    SignedObject
		now  int64
		want error
	}{
		"seq-below":      {list(t, f.root, "standard", 1, t0), t0, ErrRollback},
		"equal-seq-diff": {list(t, f.root2, "standard", 2, t0+5), t0 + 5, ErrRootMisuse},
		"expired":        {list(t, f.root, "standard", 9, t0-86400), t0 + 30, ErrExpired},
		"names-root":     {list(t, f.root, "standard", 9, t0, grant.KID(f.root2.Public())), t0, ErrRootKID},
		"rescue-root":    {list(t, f.rescue, "rescue", 9, t0), t0, ErrScopeExcluded},
		"not-yet":        {list(t, f.root, "standard", 9, t0+31), t0, ErrNotYetValid},
	} {
		if err := f.chain.AcceptList(tc.o, at(tc.now)); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v want %v", name, err, tc.want)
		}
	}
	// A later list without the kid does not un-revoke.
	if err := f.chain.AcceptList(list(t, f.root2, "standard", 3, t0+10), at(t0+10)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.chain.InstallCert(cert(t, f.root, f.iss, "standard", 4, t0, t0+86400), at(t0+10)); !errors.Is(err, ErrRevoked) {
		t.Fatalf("un-revoked by a later list: %v", err)
	}
	// State round-trips through JSON and is restored into a fresh chain.
	st := f.chain.State()
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var back State
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	g := newFixture(t, []string{"standard"})
	g.chain.Restore(back)
	if g.chain.State().Seq["standard"] != 3 {
		t.Fatal("seq not restored")
	}
	if _, err := g.chain.InstallCert(c, at(t0+10)); !errors.Is(err, ErrRevoked) {
		t.Fatalf("restored chain trusts revoked kid: %v", err)
	}
	if err := g.chain.AcceptList(l1, at(t0+10)); !errors.Is(err, ErrRollback) {
		t.Fatalf("restored chain accepted older list: %v", err)
	}
}

func TestBundle(t *testing.T) {
	f := newFixture(t, []string{"standard"})
	kid := grant.KID(f.iss.Public())
	b := TrustBundle{
		RootKIDs:    []string{grant.KID(f.root.Public())},
		IssuerCerts: []SignedObject{cert(t, f.root, f.iss, "standard", 1, t0, t0+600), cert(t, f.root, f.iss2, "standard", 2, t0, t0+600), cert(t, f.rescue, f.iss, "rescue", 1, t0, t0+60)},
		Revocations: []SignedObject{list(t, f.root, "standard", 1, t0, grant.KID(f.iss2.Public())), list(t, f.rescue, "rescue", 1, t0, kid)},
		Legacy:      []grant.TrustEntry{grant.NewTrustEntry("standard", key(t, 0x71).Public())},
		ServerTime:  t0,
	}
	err := f.chain.InstallBundle(b, at(t0))
	if !errors.Is(err, ErrRevoked) {
		t.Fatalf("lists before certs: %v", err)
	}
	es := f.chain.Store().Entries()
	if _, ok := es[kid]; !ok || len(es) != 1 {
		t.Fatalf("bundle installed %d entries", len(es))
	}
	// Device context: bundle legacy entries are trusted and pruned when unlisted.
	d, _ := New(grant.TrustConfig{Roots: []grant.TrustEntry{entry("standard", "root", f.root)}}, Options{Scopes: []string{"standard"}, BundleLegacy: true})
	b.Revocations, b.IssuerCerts = nil, nil
	if err := d.InstallBundle(b, at(t0)); err != nil {
		t.Fatal(err)
	}
	if len(d.Store().Entries()) != 1 {
		t.Fatal("legacy not installed")
	}
	b.Legacy = nil
	d.InstallBundle(b, at(t0))
	if len(d.Store().Entries()) != 0 {
		t.Fatal("unlisted legacy kept")
	}
}

func TestLimitDropsEarliest(t *testing.T) {
	f := newFixture(t, []string{"standard"})
	f.chain.opts.MaxCertified = 16
	for i := 0; i < 18; i++ {
		k := key(t, byte(0x80+2*i))
		if _, err := f.chain.InstallCert(cert(t, f.root, k, "standard", uint64(i+1), t0, t0+1000+int64(i)), at(t0)); err != nil {
			t.Fatal(err)
		}
	}
	es := f.chain.Store().Entries()
	if len(es) != 16 {
		t.Fatalf("%d entries", len(es))
	}
	for _, e := range es {
		if e.NotAfter < t0+1002 {
			t.Fatal("kept an earliest entry")
		}
	}
}

func TestNewRejectsEmptyContext(t *testing.T) {
	rescue := key(t, 0x45)
	if _, err := New(grant.TrustConfig{Roots: []grant.TrustEntry{entry("rescue", "root", rescue)}}, Options{Scopes: []string{"standard"}}); err == nil {
		t.Fatal("rescue-only configuration usable in customer context")
	}
}
