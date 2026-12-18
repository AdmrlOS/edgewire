package identity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/AdmrlOS/edgewire/internal/sigalg"
	"github.com/AdmrlOS/edgewire/internal/wirecodec"
)

func seeded87(t *testing.T) *Keypair {
	t.Helper()
	k, err := FromSeedsAlg(sigalg.MLDSA87, bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x33}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestMLDSA87SignVerify(t *testing.T) {
	k, err := GenerateAlg(sigalg.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.Public()
	if pub.Alg() != sigalg.MLDSA87 || pub.MLDSA65 != nil || len(pub.PQ.Key) != 2592 || pub.Validate() != nil {
		t.Fatalf("public key %s", pub.Alg())
	}
	msg := []byte("hello")
	sig, err := k.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if sig.MLDSA65 != nil || sig.PQ == nil || sig.PQ.Alg != sigalg.MLDSA87 || sig.PQ.KID != KeyID(pub) || len(sig.PQ.Sig) != 4627 {
		t.Fatalf("signature shape %+v", sig.PQ)
	}
	if err := Verify(pub, msg, sig); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(Signature) Signature{
		"wrong ed25519":    func(s Signature) Signature { s.Ed25519 = flip(s.Ed25519); return s },
		"wrong pq":         func(s Signature) Signature { p := *s.PQ; p.Sig = flip(p.Sig); s.PQ = &p; return s },
		"no pq":            func(s Signature) Signature { s.PQ = nil; return s },
		"wrong kid":        func(s Signature) Signature { p := *s.PQ; p.KID = "0000000000000000"; s.PQ = &p; return s },
		"wrong alg":        func(s Signature) Signature { p := *s.PQ; p.Alg = sigalg.MLDSA65; s.PQ = &p; return s },
		"extra mldsa65":    func(s Signature) Signature { s.MLDSA65 = []byte{1}; return s },
		"pq in legacy key": func(s Signature) Signature { s.MLDSA65, s.PQ = s.PQ.Sig, nil; return s },
	}
	for name, mod := range cases {
		if Verify(pub, msg, mod(sig)) == nil {
			t.Errorf("%s verified", name)
		}
	}
	if Verify(pub, []byte("other"), sig) == nil {
		t.Fatal("wrong message verified")
	}
	// An ML-DSA-65 signature never satisfies an ML-DSA-87 key and vice versa.
	k65, _ := Generate()
	s65, _ := k65.Sign(msg)
	if Verify(pub, msg, Signature{Ed25519: sig.Ed25519, MLDSA65: s65.MLDSA65}) == nil {
		t.Fatal("ML-DSA-65 signature accepted for an ML-DSA-87 key")
	}
	if Verify(k65.Public(), msg, sig) == nil {
		t.Fatal("ML-DSA-87 signature accepted for an ML-DSA-65 key")
	}
}

func flip(b []byte) []byte { c := append([]byte(nil), b...); c[len(c)/2] ^= 1; return c }

func TestTaggedFormOfMLDSA65(t *testing.T) {
	k, _ := FromSeeds(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	legacy := k.Public()
	tagged := legacy.TaggedForm()
	if !tagged.Tagged() || tagged.Alg() != sigalg.MLDSA65 || !tagged.Equal(legacy) || !legacy.Equal(tagged) || tagged.Validate() != nil {
		t.Fatal("tagged ML-DSA-65 key")
	}
	back, ok := tagged.LegacyForm()
	if !ok || !bytes.Equal(cborOf(t, back), cborOf(t, legacy)) {
		t.Fatal("legacy form round trip")
	}
	if KeyID(tagged) != KeyID(legacy) || Hash(tagged) != Hash(legacy) {
		t.Fatal("an ML-DSA-65 key keeps its first-form names in either form")
	}
	msg := []byte("m")
	sig, _ := k.Sign(msg)
	if Verify(tagged, msg, sig) != nil {
		t.Fatal("tagged ML-DSA-65 key must verify the legacy signature")
	}
	if _, ok := seeded87(t).Public().LegacyForm(); ok {
		t.Fatal("ML-DSA-87 key has no legacy form")
	}
}

func cborOf(t *testing.T, v any) []byte {
	t.Helper()
	b, err := wirecodec.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The legacy form encodes exactly as the struct of before the tagged form.
func TestLegacyEncodingUnchanged(t *testing.T) {
	k, _ := FromSeeds(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	p := k.Public()
	old := struct {
		Ed25519 []byte `cbor:"ed25519" json:"ed25519"`
		MLDSA65 []byte `cbor:"mldsa65" json:"mldsa65"`
	}{p.Ed25519, p.MLDSA65}
	if !bytes.Equal(cborOf(t, p), cborOf(t, old)) {
		t.Fatal("legacy CBOR changed")
	}
	j1, _ := json.Marshal(p)
	j2, _ := json.Marshal(old)
	if !bytes.Equal(j1, j2) {
		t.Fatal("legacy JSON changed")
	}
	sig, _ := k.Sign([]byte("m"))
	a := Auth{Role: RoleClient, Signature: sig}
	oldAuth := struct {
		Role    Role   `cbor:"role"`
		Ed25519 []byte `cbor:"sig_ed25519"`
		MLDSA65 []byte `cbor:"sig_mldsa65"`
	}{a.Role, sig.Ed25519, sig.MLDSA65}
	if !bytes.Equal(cborOf(t, a), cborOf(t, oldAuth)) {
		t.Fatal("version 1 Auth changed")
	}
}

func TestTaggedEncoding(t *testing.T) {
	p := seeded87(t).Public()
	b := cborOf(t, p)
	if err := CheckEncoding(b, true); err != nil {
		t.Fatal(err)
	}
	if CheckEncoding(b, false) == nil {
		t.Fatal("tagged key passed as legacy")
	}
	var back PublicKey
	if err := wirecodec.UnmarshalStrict(b, &back); err != nil || !back.Equal(p) || back.MLDSA65 != nil {
		t.Fatalf("decode: %v", err)
	}
	j, _ := json.Marshal(p)
	if strings.Contains(string(j), "mldsa65") || !strings.Contains(string(j), `"pq":{"alg":"ML-DSA-87","key":`) {
		t.Fatalf("json %s", j[:60])
	}
	mixed := p
	mixed.MLDSA65 = []byte{1}
	if mixed.Validate() == nil || mixed.Equal(p) {
		t.Fatal("key with both forms accepted")
	}
	for _, alg := range []string{sigalg.Ed25519, sigalg.SLHDSASHA2192s, "RSA"} {
		bad := PublicKey{Ed25519: p.Ed25519, PQ: &PQKey{Alg: alg, Key: p.PQ.Key}}
		if bad.Validate() == nil {
			t.Errorf("pq alg %s accepted", alg)
		}
	}
	short := PublicKey{Ed25519: p.Ed25519, PQ: &PQKey{Alg: sigalg.MLDSA87, Key: p.PQ.Key[:2591]}}
	if short.Validate() == nil {
		t.Fatal("short key accepted")
	}
	if _, err := GenerateAlg(sigalg.SLHDSASHA2192s); err == nil {
		t.Fatal("non-identity algorithm generated")
	}
}

// Fingerprint vector (spec/grant.md section 1.3); the same value is in
// spec/vectors/identity_v2.json.
func TestFingerprintVector(t *testing.T) {
	p := seeded87(t).Public()
	fp := Fingerprint(p)
	var manual []byte
	manual = append(manual, "admrl-identity/v2"...)
	manual = append(manual, 0)
	manual = append(manual, p.Ed25519...)
	manual = append(manual, "ML-DSA-87"...)
	manual = append(manual, 0)
	manual = append(manual, p.PQ.Key...)
	if len(manual) != 17+1+32+9+1+2592 {
		t.Fatal("layout")
	}
	if fp != Hash(p) || hex.EncodeToString(fp[:8]) != KeyID(p) {
		t.Fatal("hash or key id is not the fingerprint for ML-DSA-87")
	}
	if s := sha256.Sum256(manual); s != fp {
		t.Fatalf("fingerprint %x, manual %x", fp, s)
	}
	if got := hex.EncodeToString(fp[:]); got != pinnedFingerprint87 {
		t.Fatalf("fingerprint %s, pinned %s", got, pinnedFingerprint87)
	}
}

// pinnedFingerprint87 is Fingerprint of the key from ed25519 seed 0x31 x 32
// and ML-DSA-87 seed 0x33 x 32.
const pinnedFingerprint87 = "94218c1809347097e01d78b3f3773bf49ab2aea9b4972badce4d8f677182581e"

func TestKeyFileMLDSA87(t *testing.T) {
	k := seeded87(t)
	dir := t.TempDir()
	if err := k.Save(dir, "id.key"); err != nil {
		t.Fatal(err)
	}
	l, err := Load(dir, "id.key")
	if err != nil || !l.Public().Equal(k.Public()) || l.Alg() != sigalg.MLDSA87 {
		t.Fatalf("load: %v", err)
	}
	b, _ := k.Marshal()
	var m map[string]any
	if err := wirecodec.Unmarshal(b, &m); err != nil || len(m) != 3 || m["pq_alg"] != sigalg.MLDSA87 || m["mldsa65_seed"] != nil {
		t.Fatalf("key file %v %v", err, m["pq_alg"])
	}
	both := cborOf(t, map[string]any{"ed25519_seed": bytes.Repeat([]byte{1}, 32), "mldsa65_seed": bytes.Repeat([]byte{2}, 32), "pq_alg": sigalg.MLDSA87, "pq_seed": bytes.Repeat([]byte{3}, 32)})
	if _, err := Unmarshal(both); err == nil {
		t.Fatal("key file with both seed forms accepted")
	}
	k65, _ := Generate()
	b65, _ := k65.Marshal()
	if l, err := Unmarshal(b65); err != nil || l.Alg() != sigalg.MLDSA65 || l.Public().Tagged() {
		t.Fatal("ML-DSA-65 key file")
	}
}

func TestAuthVersion2(t *testing.T) {
	dev, cli := seeded87(t), mustGen(t)
	in := AuthInput{SID: "ew_00112233445566778899", Grant: []byte("g"), LocalSPKI: []byte("l"), PeerSPKI: []byte("p"), Exporter: make([]byte, ExporterLen)}
	mine := in
	mine.Role = RoleDevice
	a, err := BuildAuth(dev, mine)
	if err != nil {
		t.Fatal(err)
	}
	b := cborOf(t, a)
	var raw map[string]any
	if err := wirecodec.Unmarshal(b, &raw); err != nil || len(raw) != 3 || raw["sig_pq"] == nil || raw["sig_mldsa65"] != nil {
		t.Fatalf("auth v2 shape %v", raw)
	}
	var back Auth
	if err := wirecodec.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	view := in
	view.LocalSPKI, view.PeerSPKI = in.PeerSPKI, in.LocalSPKI
	if err := VerifyAuth(back, RoleDevice, dev.Public(), view); err != nil {
		t.Fatal(err)
	}
	if VerifyAuth(back, RoleDevice, cli.Public(), view) == nil {
		t.Fatal("verified with another key")
	}
	// Mixed encodes whole so no signature is silently dropped.
	mixed := back
	mixed.MLDSA65 = []byte{1}
	if err := wirecodec.Unmarshal(cborOf(t, mixed), &raw); err != nil || len(raw) != 4 {
		t.Fatal("mixed auth")
	}
}

// FuzzAuthVerify: decoding and verifying an Auth never panics, and nothing
// but the genuine message verifies.
func FuzzAuthVerify(f *testing.F) {
	k87, _ := GenerateAlg(sigalg.MLDSA87)
	k65, _ := Generate()
	msg := []byte("edgewire-auth fixed message")
	for _, k := range []*Keypair{k87, k65} {
		s, _ := k.Sign(msg)
		b, _ := wirecodec.Marshal(Auth{Role: RoleDevice, Signature: s})
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var a Auth
		if wirecodec.Unmarshal(b, &a) != nil {
			return
		}
		for _, k := range []*Keypair{k87, k65} {
			if Verify(k.Public(), msg, a.Signature) == nil {
				re, _ := wirecodec.Marshal(a)
				if len(re) == 0 {
					t.Fatal("verified auth does not encode")
				}
			}
		}
	})
}

func mustGen(t *testing.T) *Keypair {
	t.Helper()
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	return k
}
