package trustchain

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"testing"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/lanauth"
	"github.com/AdmrlOS/edgewire/internal/sigalg"
	"github.com/AdmrlOS/edgewire/internal/wirecodec"
)

// v2Object builds a version 2 object from given signatures. Test-only: the
// SDK mints nothing, and the ceremony tool stays on version 1 until the
// production key ceremony.
func v2Object(kid string, body []byte, sigs ...sigalg.Sig) SignedObject {
	return SignedObject{KID: kid, Body: body, Sigs: append([]sigalg.Sig{}, sigs...)}
}

// hybridSigs is the root's Ed25519 and ML-DSA-65 signatures as tagged entries.
func hybridSigs(t testing.TB, k *identity.Keypair, domain string, body []byte) []sigalg.Sig {
	t.Helper()
	sig, err := k.Sign(append([]byte(domain), body...))
	if err != nil {
		t.Fatal(err)
	}
	kid := grant.KID(k.Public())
	return []sigalg.Sig{{Alg: sigalg.Ed25519, KID: kid, Sig: sig.Ed25519}, {Alg: sigalg.MLDSA65, KID: kid, Sig: sig.MLDSA65}}
}

type v2Fixture struct {
	plain, ratchet *identity.Keypair // roots without and with an ML-DSA-87 key
	ml87           *mldsa.PrivateKey
	iss            *identity.Keypair
	chain          *Chain
}

func newV2Fixture(t testing.TB) *v2Fixture {
	t.Helper()
	ml87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	f := &v2Fixture{plain: key(t, 0x41), ratchet: key(t, 0x43), ml87: ml87, iss: key(t, 0x51)}
	r := entry("standard", "root", f.ratchet)
	r.Keys = []grant.TrustKey{{Alg: sigalg.MLDSA87, Key: base64.URLEncoding.EncodeToString(ml87.PublicKey().Bytes())}}
	b, _ := json.Marshal([]grant.TrustEntry{entry("standard", "root", f.plain), r})
	cfg, err := grant.ParseTrustConfig(b)
	if err != nil {
		t.Fatal(err)
	}
	if f.chain, err = New(cfg, Options{Scopes: []string{"standard"}}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *v2Fixture) ml87Sig(t testing.TB, domain string, body []byte) sigalg.Sig {
	t.Helper()
	s, err := f.ml87.Sign(nil, append([]byte(domain), body...), nil)
	if err != nil {
		t.Fatal(err)
	}
	return sigalg.Sig{Alg: sigalg.MLDSA87, KID: grant.KID(f.ratchet.Public()), Sig: s}
}

func TestVersion2Verification(t *testing.T) {
	f := newV2Fixture(t)
	body, _ := wirecodec.Marshal(IssuerCert{V: 1, KID: grant.KID(f.iss.Public()), Scope: "standard", Pub: f.iss.Public(), Serial: 1, NBF: t0 - 60, EXP: t0 + 86400})
	plainKID, ratchetKID := grant.KID(f.plain.Public()), grant.KID(f.ratchet.Public())
	plainSigs := hybridSigs(t, f.plain, DomainCert, body)
	ratchetSigs := append(hybridSigs(t, f.ratchet, DomainCert, body), f.ml87Sig(t, DomainCert, body))
	v1Plain, _ := sign(f.plain, DomainCert, body)
	v1Ratchet, _ := sign(f.ratchet, DomainCert, body)
	mixed := v2Object(plainKID, body, plainSigs...)
	mixed.SigEd25519 = plainSigs[0].Sig
	tooMany := v2Object(plainKID, body, append(append([]sigalg.Sig{}, plainSigs...), make([]sigalg.Sig, 15)...)...)
	// Ignored signatures (unknown alg, other kid) push a valid object past the
	// version 1 cap but within the version 2 cap.
	padded := v2Object(plainKID, body, append(append([]sigalg.Sig{}, plainSigs...), sigalg.Sig{Alg: "X", KID: "other", Sig: make([]byte, 40<<10)})...)
	huge := v2Object(plainKID, body, append(append([]sigalg.Sig{}, plainSigs...), sigalg.Sig{Alg: "X", KID: "other", Sig: make([]byte, MaxObjectBytesV2)})...)
	flipped := append([]sigalg.Sig{}, ratchetSigs...)
	flipped[2] = sigalg.Sig{Alg: flipped[2].Alg, KID: flipped[2].KID, Sig: append([]byte{flipped[2].Sig[0] ^ 1}, flipped[2].Sig[1:]...)}
	wrongDomain := append(hybridSigs(t, f.ratchet, grant.Domain, body), f.ml87Sig(t, grant.Domain, body))

	for name, tc := range map[string]struct {
		o    SignedObject
		want error
	}{
		"v1 under a root without keys":       {v1Plain, nil},
		"v2 under a root without keys":       {v2Object(plainKID, body, plainSigs...), nil},
		"v2 order and extra ignored":         {v2Object(ratchetKID, body, append([]sigalg.Sig{ratchetSigs[2], {Alg: "RSA", KID: ratchetKID, Sig: []byte{1}}}, ratchetSigs[:2]...)...), nil},
		"v2 under a ratcheted root":          {v2Object(ratchetKID, body, ratchetSigs...), nil},
		"v2 past the v1 cap":                 {padded, nil},
		"v1 under a ratcheted root":          {v1Ratchet, ErrSignature},
		"v2 missing the ML-DSA-87 signature": {v2Object(ratchetKID, body, ratchetSigs[:2]...), ErrSignature},
		"v2 missing ML-DSA-65":               {v2Object(plainKID, body, plainSigs[0]), ErrSignature},
		"v2 missing Ed25519":                 {v2Object(ratchetKID, body, ratchetSigs[1:]...), ErrSignature},
		"v2 flipped ML-DSA-87 signature":     {v2Object(ratchetKID, body, flipped...), ErrSignature},
		"v2 signatures by another kid":       {v2Object(ratchetKID, body, plainSigs...), ErrSignature},
		"v2 under edgewire-grant":            {v2Object(ratchetKID, body, wrongDomain...), ErrSignature},
		"v2 empty list":                      {v2Object(plainKID, body), ErrSignature},
		"both versions in one object":        {mixed, ErrMalformed},
		"17 signatures":                      {tooMany, ErrMalformed},
		"v2 over 64 KiB":                     {huge, ErrMalformed},
	} {
		if _, err := f.chain.VerifyCert(tc.o, at(t0)); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v want %v", name, err, tc.want)
		}
	}
}

func TestVersion2RevocationList(t *testing.T) {
	f := newV2Fixture(t)
	l := RevocationList{V: 1, Scope: "standard", Seq: 2, IssuedAt: t0 - 60, EXP: t0 + 86400, Revoked: []Revoked{{KID: grant.KID(f.iss.Public()), Until: t0 + 600}}}
	body, _ := wirecodec.Marshal(l)
	kid := grant.KID(f.ratchet.Public())
	o := v2Object(kid, body, append(hybridSigs(t, f.ratchet, DomainRevocation, body), f.ml87Sig(t, DomainRevocation, body))...)
	v1, _ := sign(f.ratchet, DomainRevocation, body)
	if err := f.chain.AcceptList(v1, at(t0)); !errors.Is(err, ErrSignature) {
		t.Fatalf("v1 list under ratcheted root: %v", err)
	}
	if err := f.chain.AcceptList(o, at(t0)); err != nil {
		t.Fatal(err)
	}
	// The stored list bytes are the version 2 envelope and decode again: the
	// same list re-presented is a no-op.
	if err := f.chain.AcceptList(o, at(t0)); err != nil {
		t.Fatalf("re-present: %v", err)
	}
	st := f.chain.State()
	if got, err := DecodeSignedObject(st.ListBytes["standard"]); err != nil || !reflect.DeepEqual(got, o) {
		t.Fatalf("stored list: %v", err)
	}
	if _, err := f.chain.VerifyCert(cert(t, f.plain, f.iss, "standard", 1, t0-60, t0+600), at(t0)); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked kid: %v", err)
	}
}

// Version 2 is for root-signed objects only: VerifyDomain (issuer-signed LAN
// objects) refuses it.
func TestVerifyDomainRefusesVersion2(t *testing.T) {
	k := key(t, 0x51)
	o := v2Object(grant.KID(k.Public()), []byte{0xa0}, hybridSigs(t, k, "edgewire-lan-cred", []byte{0xa0})...)
	if err := o.VerifyDomain("edgewire-lan-cred", k.Public()); !errors.Is(err, ErrSignature) {
		t.Fatalf("got %v", err)
	}
}

func keysOf(t *testing.T, b []byte, decode func([]byte, any) error) []string {
	t.Helper()
	var m map[string]json.RawMessage
	if decode == nil {
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
	} else {
		var c map[string]any
		if err := decode(b, &c); err != nil {
			t.Fatal(err)
		}
		m = map[string]json.RawMessage{}
		for k := range c {
			m[k] = nil
		}
	}
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func TestVersion2Encoding(t *testing.T) {
	k := key(t, 0x41)
	body := []byte{0xa1, 0x61, 0x76, 0x01}
	v1, _ := sign(k, DomainCert, body)
	v2 := v2Object(v1.KID, body, hybridSigs(t, k, DomainCert, body)...)

	for _, c := range []struct {
		o    SignedObject
		keys []string
	}{{v1, []string{"body", "kid", "sig_ed25519", "sig_mldsa65"}}, {v2, []string{"body", "kid", "sigs"}}, {SignedObject{}, []string{"body", "kid", "sig_ed25519", "sig_mldsa65"}}} {
		enc, err := c.o.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if got := keysOf(t, enc, wirecodec.Unmarshal); !reflect.DeepEqual(got, c.keys) {
			t.Errorf("CBOR keys %v want %v", got, c.keys)
		}
		j, _ := json.Marshal(c.o)
		if got := keysOf(t, j, nil); !reflect.DeepEqual(got, c.keys) {
			t.Errorf("JSON keys %v want %v", got, c.keys)
		}
		var back SignedObject
		if err := json.Unmarshal(j, &back); err != nil || !bytes.Equal(must(back.Encode()), enc) {
			t.Errorf("JSON round trip: %v", err)
		}
		// lanauth.Object carries the same envelope inside LAN Auth.
		if l, err := wirecodec.Marshal(lanauth.Object(c.o)); err != nil || !bytes.Equal(l, enc) {
			t.Errorf("lanauth.Object encodes differently: %v", err)
		}
		if c.o.KID == "" {
			continue
		}
		got, err := DecodeSignedObject(enc)
		if err != nil || !reflect.DeepEqual(got, c.o) {
			t.Errorf("decode: %v", err)
		}
		var viaLAN lanauth.Object
		if err := wirecodec.Unmarshal(enc, &viaLAN); err != nil || !reflect.DeepEqual(SignedObject(viaLAN), c.o) {
			t.Errorf("lanauth decode: %v", err)
		}
	}

	// An object holding both versions is invalid and encodes whole, so a
	// reader sees (and refuses) both.
	mixed := v2
	mixed.SigEd25519 = v1.SigEd25519
	all := []string{"body", "kid", "sig_ed25519", "sig_mldsa65", "sigs"}
	if got := keysOf(t, must(mixed.Encode()), wirecodec.Unmarshal); !reflect.DeepEqual(got, all) {
		t.Errorf("mixed CBOR keys %v", got)
	}
	if got := keysOf(t, must(json.Marshal(mixed)), nil); !reflect.DeepEqual(got, all) {
		t.Errorf("mixed JSON keys %v", got)
	}
	if l := must(wirecodec.Marshal(lanauth.Object(mixed))); !bytes.Equal(l, must(mixed.Encode())) {
		t.Error("mixed lanauth.Object encodes differently")
	}
	if _, err := DecodeSignedObject(must(mixed.Encode())); !errors.Is(err, ErrMalformed) {
		t.Errorf("mixed decodes: %v", err)
	}

	// Strict decoding: the key set is one version exactly.
	enc := func(v any) []byte { return must(wirecodec.Marshal(v)) }
	sigs := v2.Sigs
	for name, b := range map[string][]byte{
		"both versions":       enc(map[string]any{"kid": v2.KID, "body": body, "sigs": sigs, "sig_ed25519": v1.SigEd25519}),
		"sigs null":           enc(map[string]any{"kid": v2.KID, "body": body, "sigs": nil}),
		"v2 missing body":     enc(map[string]any{"kid": v2.KID, "sigs": sigs}),
		"v2 unknown key":      enc(map[string]any{"kid": v2.KID, "body": body, "sigs": sigs, "x": 1}),
		"sig unknown key":     enc(map[string]any{"kid": v2.KID, "body": body, "sigs": []map[string]any{{"alg": "Ed25519", "kid": v2.KID, "sig": []byte{1}, "x": 1}}}),
		"sig missing key":     enc(map[string]any{"kid": v2.KID, "body": body, "sigs": []map[string]any{{"alg": "Ed25519", "sig": []byte{1}}}}),
		"sigs not an array":   enc(map[string]any{"kid": v2.KID, "body": body, "sigs": 1}),
		"v1 over 16 KiB":      enc(SignedObject{KID: v1.KID, Body: body, SigEd25519: v1.SigEd25519, SigMLDSA65: make([]byte, MaxObjectBytes)}),
		"v2 over 64 KiB":      enc(v2Object(v1.KID, body, sigalg.Sig{Alg: "X", KID: "x", Sig: make([]byte, MaxObjectBytesV2)})),
		"v2 with 17 sigs":     enc(v2Object(v1.KID, body, make([]sigalg.Sig, 17)...)),
		"not deterministic":   append([]byte{0xbf}, append(enc(map[string]any{"kid": v2.KID, "body": body, "sigs": sigs})[1:], 0xff)...),
		"v1 key set and sigs": enc(map[string]any{"kid": v2.KID, "body": body, "sig_ed25519": v1.SigEd25519, "sig_mldsa65": v1.SigMLDSA65, "sigs": sigs}),
	} {
		if _, err := DecodeSignedObject(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	// A version 2 object between the two caps decodes.
	mid := enc(v2Object(v1.KID, body, sigalg.Sig{Alg: "X", KID: "x", Sig: make([]byte, 40<<10)}))
	if _, err := DecodeSignedObject(mid); err != nil {
		t.Fatalf("v2 of %d bytes: %v", len(mid), err)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func FuzzDecodeSignedObject(f *testing.F) {
	k := key(f, 0x41)
	body := []byte{0xa1, 0x61, 0x76, 0x01}
	v1, _ := sign(k, DomainCert, body)
	f.Add(must(v1.Encode()))
	f.Add(must(v2Object(v1.KID, body, hybridSigs(f, k, DomainCert, body)...).Encode()))
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		o, err := DecodeSignedObject(b)
		if err != nil {
			return
		}
		// Whatever decodes re-encodes to the same bytes within its cap.
		enc, err := o.Encode()
		if err != nil || !bytes.Equal(enc, b) || o.check() != nil {
			t.Fatalf("decoded object does not round trip: %v", err)
		}
		_ = o.verifyRoot(DomainCert, Root{Pub: k.Public()})
	})
}
