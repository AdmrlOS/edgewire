// spec/vectors/trust_v2.json (spec/trust.md section 11.1): version 2 signed
// objects and root entries with keys. Every value is deterministic from fixed
// seeds except the SLH-DSA-SHA2-192s key and signatures, which Go cannot
// make: `go test ./spec -run TestTrustV2Vectors -update-v2 [-openssl path]`
// makes them with OpenSSL 3.5 or later (fresh key, private half deleted) and
// rewrites the file. `go test ./spec` reads the SLH-DSA public key and
// signatures back from the file, rebuilds everything else, checks the file
// byte for byte and replays every verdict.
package spec_test

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/sigalg"
	"github.com/AdmrlOS/edgewire/internal/sigalg/slhdsa"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
)

var (
	updateV2 = flag.Bool("update-v2", false, "rewrite spec/vectors/trust_v2.json (needs OpenSSL 3.5 or later)")
	openssl  = flag.String("openssl", "openssl", "OpenSSL binary for -update-v2")
)

// pqKey is a root with further keys: the hybrid seeds as trust.json, an
// ML-DSA-87 seed and the SLH-DSA-SHA2-192s public key (no seed: OpenSSL made
// it and the private half was deleted).
type pqKey struct {
	seedKey
	MLDSA87 string `json:"mldsa87_seed"`
	SLHDSA  string `json:"slhdsa_sha2_192s_pub"`
	ml87    *mldsa.PrivateKey
	slhPub  []byte
}

type vectorsV2 struct {
	Version string            `json:"version"`
	Keys    map[string]any    `json:"keys"`
	Trust   json.RawMessage   `json:"trust"`
	Domains map[string]string `json:"domains"`
	Cases   []tcase           `json:"cases"`
}

// slhSigner returns the SLH-DSA signature of a message.
type slhSigner func(msg []byte) []byte

func newPQ(ed, ml, ml87 byte, slhPub []byte) pqKey {
	seed := bytes.Repeat([]byte{ml87}, 32)
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		panic(err)
	}
	return pqKey{seedKey: newSeed(ed, ml), MLDSA87: h(seed), SLHDSA: h(slhPub), ml87: k, slhPub: slhPub}
}

func (k pqKey) entry() grant.TrustEntry {
	e := entry("standard", "root", k.seedKey, 0)
	e.Keys = []grant.TrustKey{{Alg: sigalg.MLDSA87, Key: base64.URLEncoding.EncodeToString(k.ml87.PublicKey().Bytes())},
		{Alg: sigalg.SLHDSASHA2192s, Key: base64.URLEncoding.EncodeToString(k.slhPub)}}
	return e
}

// hybrid is a root's Ed25519 and ML-DSA-65 signatures as tagged entries.
func hybrid(k seedKey, msg []byte) []sigalg.Sig {
	s, err := k.k.Sign(msg)
	if err != nil {
		panic(err)
	}
	return []sigalg.Sig{{Alg: sigalg.Ed25519, KID: k.KID, Sig: s.Ed25519}, {Alg: sigalg.MLDSA65, KID: k.KID, Sig: s.MLDSA65}}
}

// all is every signature a root with keys makes, in registry order of the
// entry: Ed25519, ML-DSA-65, ML-DSA-87, SLH-DSA-SHA2-192s.
func (k pqKey) all(slh slhSigner, msg []byte) []sigalg.Sig {
	s, err := k.ml87.SignDeterministic(msg, nil)
	if err != nil {
		panic(err)
	}
	return append(hybrid(k.seedKey, msg), sigalg.Sig{Alg: sigalg.MLDSA87, KID: k.KID, Sig: s}, sigalg.Sig{Alg: sigalg.SLHDSASHA2192s, KID: k.KID, Sig: slh(msg)})
}

// v2 builds a version 2 object from given signatures (test-only minting).
func v2(kid string, body []byte, sigs ...sigalg.Sig) trustchain.SignedObject {
	return trustchain.SignedObject{KID: kid, Body: body, Sigs: append([]sigalg.Sig{}, sigs...)}
}

func without(sigs []sigalg.Sig, alg string) []sigalg.Sig {
	var out []sigalg.Sig
	for _, s := range sigs {
		if s.Alg != alg {
			out = append(out, s)
		}
	}
	return out
}

func detailV2(o trustchain.SignedObject, domain string) map[string]string {
	env, _ := o.Encode()
	j, _ := json.Marshal(o)
	d := map[string]string{
		"body_cbor": h(o.Body), "body_cbor_sha256": sum(o.Body), "signed_message_prefix": h([]byte(domain)),
		"envelope_cbor_len": strconv.Itoa(len(env)), "envelope_cbor_sha256": sum(env), "json": string(j),
	}
	for _, s := range o.Sigs {
		d["sig_"+s.Alg+"_len"], d["sig_"+s.Alg+"_sha256"] = strconv.Itoa(len(s.Sig)), sum(s.Sig)
	}
	if len(env) <= 8<<10 {
		d["envelope_cbor"] = h(env)
	}
	return d
}

// v2Bodies are the certificate and list bodies the SLH-DSA key signs.
func v2Bodies(k keys) (cert, list []byte) {
	cert = certBody(certOf(k.iss, "standard", 7, t0-3600, t0+86400))
	l, _ := trustchain.SignList(k.root.k, trustchain.RevocationList{V: 1, Scope: "standard", Seq: 5, IssuedAt: t0 - 60, EXP: t0 + 86400,
		Revoked: []trustchain.Revoked{{KID: k.iss2.KID, Until: t0 + 7776000}}})
	return cert, l.Body
}

func buildV2(slhPub []byte, slh slhSigner) vectorsV2 {
	k := allKeys()
	pq := newPQ(0x67, 0x68, 0x69, slhPub)
	std := []string{"standard"}
	cb, lb := v2Bodies(k)
	certMsg := append([]byte(trustchain.DomainCert), cb...)
	listMsg := append([]byte(trustchain.DomainRevocation), lb...)

	pqCert := pq.all(slh, certMsg)
	good := v2(pq.KID, cb, pqCert...)
	plain := v2(k.root.KID, cb, hybrid(k.root, certMsg)...)
	list := v2(pq.KID, lb, pq.all(slh, listMsg)...)
	flipped := append([]sigalg.Sig{}, pqCert...)
	bad := append([]byte{}, flipped[3].Sig...)
	bad[100] ^= 1
	flipped[3] = sigalg.Sig{Alg: flipped[3].Alg, KID: flipped[3].KID, Sig: bad}
	mixed := good
	mixed.SigEd25519 = pqCert[0].Sig
	seventeen := v2(pq.KID, cb, append(append([]sigalg.Sig{}, pqCert...), make([]sigalg.Sig, 13)...)...)
	for i := 4; i < 17; i++ {
		seventeen.Sigs[i] = sigalg.Sig{Alg: "X", KID: "x", Sig: []byte{byte(i)}}
	}
	huge := v2(pq.KID, cb, append(append([]sigalg.Sig{}, pqCert...), sigalg.Sig{Alg: "X", KID: "x", Sig: make([]byte, 40<<10)})...)

	rootKeys := func(keys ...grant.TrustKey) grant.TrustEntry {
		e := entry("standard", "root", k.root2, 0)
		e.Keys = keys
		return e
	}
	issuerKeys := entry("standard", "issuer", k.legacy, t0+86400)
	issuerKeys.Keys = pq.entry().Keys[:1]
	ml87 := pq.entry().Keys[0]
	tf := func(es ...grant.TrustEntry) json.RawMessage { b, _ := json.Marshal(es); return b }
	var m []map[string]any
	_ = json.Unmarshal(tf(rootKeys()), &m)
	m[0]["keys"] = []any{}
	emptyKeys, _ := json.Marshal(m)

	cases := []tcase{
		{Name: "v2 certificate under a root with keys (four signatures)", Kind: "cert", Context: std, Now: t0, Object: ptr(good), Detail: detailV2(good, trustchain.DomainCert), Expect: "ok"},
		{Name: "v2 certificate under a root without keys (Ed25519 and ML-DSA-65)", Kind: "cert", Context: std, Now: t0, Object: ptr(plain), Detail: detailV2(plain, trustchain.DomainCert), Expect: "ok"},
		{Name: "v2 revocation list under a root with keys", Kind: "list", Context: std, Now: t0, Object: ptr(list), Detail: detailV2(list, trustchain.DomainRevocation), Expect: "ok"},
		{Name: "v1 certificate under a root without keys", Kind: "cert", Context: std, Now: t0, Object: ptr(signRaw(k.root, trustchain.DomainCert, cb)), Expect: "ok"},
		{Name: "trust file with keys on a root", Kind: "trust_file", Expect: "ok", TrustFile: tf(pq.entry(), entry("standard", "issuer", k.legacy, t0+86400))},

		{Name: "v1 certificate under a root with keys", Kind: "cert", Context: std, Now: t0, Object: ptr(signRaw(pq.seedKey, trustchain.DomainCert, cb)), Expect: "reject", Reason: "signature"},
		{Name: "v2 certificate without the SLH-DSA signature", Kind: "cert", Context: std, Now: t0, Object: ptr(v2(pq.KID, cb, without(pqCert, sigalg.SLHDSASHA2192s)...)), Expect: "reject", Reason: "signature"},
		{Name: "v2 certificate without the ML-DSA-87 signature", Kind: "cert", Context: std, Now: t0, Object: ptr(v2(pq.KID, cb, without(pqCert, sigalg.MLDSA87)...)), Expect: "reject", Reason: "signature"},
		{Name: "v2 certificate without the ML-DSA-65 signature", Kind: "cert", Context: std, Now: t0, Object: ptr(v2(pq.KID, cb, without(pqCert, sigalg.MLDSA65)...)), Expect: "reject", Reason: "signature"},
		{Name: "v2 certificate with one SLH-DSA bit flipped", Kind: "cert", Context: std, Now: t0, Object: ptr(v2(pq.KID, cb, flipped...)), Expect: "reject", Reason: "signature"},
		{Name: "v2 certificate, root without keys, Ed25519 only", Kind: "cert", Context: std, Now: t0, Object: ptr(v2(k.root.KID, cb, hybrid(k.root, certMsg)[0])), Expect: "reject", Reason: "signature"},
		{Name: "v2 certificate whose signatures name another kid", Kind: "cert", Context: std, Now: t0, Object: ptr(v2(pq.KID, cb, hybrid(k.root, certMsg)...)), Expect: "reject", Reason: "signature"},
		{Name: "v2 revocation list without the SLH-DSA signature", Kind: "list", Context: std, Now: t0, Object: ptr(v2(pq.KID, lb, without(list.Sigs, sigalg.SLHDSASHA2192s)...)), Expect: "reject", Reason: "signature"},
		{Name: "both signature versions in one object", Kind: "cert", Context: std, Now: t0, Object: ptr(mixed), Expect: "reject", Reason: "malformed"},
		{Name: "17 signatures", Kind: "cert", Context: std, Now: t0, Object: ptr(seventeen), Expect: "reject", Reason: "malformed"},
		{Name: "v2 envelope over 64 KiB", Kind: "cert", Context: std, Now: t0, Object: ptr(huge), Expect: "reject", Reason: "malformed"},
		{Name: "trust file with keys on an issuer", Kind: "trust_file", Expect: "reject", Reason: "trust_file", TrustFile: tf(pq.entry(), issuerKeys)},
		{Name: "trust file with an unknown key alg", Kind: "trust_file", Expect: "reject", Reason: "trust_file", TrustFile: tf(rootKeys(grant.TrustKey{Alg: "RSA", Key: ml87.Key}))},
		{Name: "trust file with ML-DSA-65 in keys", Kind: "trust_file", Expect: "reject", Reason: "trust_file", TrustFile: tf(rootKeys(grant.TrustKey{Alg: sigalg.MLDSA65, Key: ml87.Key}))},
		{Name: "trust file with a key of the wrong size", Kind: "trust_file", Expect: "reject", Reason: "trust_file", TrustFile: tf(rootKeys(grant.TrustKey{Alg: sigalg.SLHDSASHA2192s, Key: ml87.Key}))},
		{Name: "trust file with one alg twice", Kind: "trust_file", Expect: "reject", Reason: "trust_file", TrustFile: tf(rootKeys(ml87, ml87))},
		{Name: "trust file with an empty keys list", Kind: "trust_file", Expect: "reject", Reason: "trust_file", TrustFile: emptyKeys},
	}
	trust := tf(entry("standard", "root", k.root, 0), pq.entry())
	return vectorsV2{Version: "3.0", Trust: trust, Cases: cases,
		Keys:    map[string]any{"root": k.root, "root2": k.root2, "root_pq": pq, "issuer": k.iss, "issuer2": k.iss2, "legacy": k.legacy},
		Domains: map[string]string{"cert": h([]byte(trustchain.DomainCert)), "revocation": h([]byte(trustchain.DomainRevocation))}}
}

// opensslSLH makes a fresh SLH-DSA-SHA2-192s key and signs msgs with
// `openssl pkeyutl -sign -rawin` (pure, empty context). The key lives in a
// temporary directory removed before returning.
func opensslSLH(t *testing.T, msgs ...[]byte) ([]byte, slhSigner) {
	dir := t.TempDir()
	defer os.RemoveAll(dir)
	run := func(args ...string) {
		if out, err := exec.Command(*openssl, args...).CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v\n%s", args, err, out)
		}
	}
	keyPath, pubPath := filepath.Join(dir, "key.pem"), filepath.Join(dir, "pub.der")
	run("genpkey", "-algorithm", "SLH-DSA-SHA2-192s", "-out", keyPath)
	run("pkey", "-in", keyPath, "-pubout", "-outform", "DER", "-out", pubPath)
	der, err := os.ReadFile(pubPath)
	if err != nil || len(der) < slhdsa.PublicKeySize {
		t.Fatalf("public key: %v", err)
	}
	pub := der[len(der)-slhdsa.PublicKeySize:]
	sigs := map[string][]byte{}
	for i, m := range msgs {
		in, out := filepath.Join(dir, "msg"+strconv.Itoa(i)), filepath.Join(dir, "sig"+strconv.Itoa(i))
		if err := os.WriteFile(in, m, 0o600); err != nil {
			t.Fatal(err)
		}
		run("pkeyutl", "-sign", "-rawin", "-inkey", keyPath, "-in", in, "-out", out)
		s, err := os.ReadFile(out)
		if err != nil || !slhdsa.Verify(pub, m, s) {
			t.Fatalf("OpenSSL SLH-DSA signature does not verify: %v", err)
		}
		sigs[string(m)] = s
	}
	return pub, func(m []byte) []byte { return sigs[string(m)] }
}

// fromFile reads the SLH-DSA key and the valid SLH-DSA signatures back.
func fromFile(t *testing.T, disk []byte) ([]byte, slhSigner) {
	var file struct {
		Keys struct {
			PQ struct {
				SLHDSA string `json:"slhdsa_sha2_192s_pub"`
			} `json:"root_pq"`
		} `json:"keys"`
		Cases []tcase `json:"cases"`
	}
	if err := json.Unmarshal(disk, &file); err != nil {
		t.Fatal(err)
	}
	pub, err := hex.DecodeString(file.Keys.PQ.SLHDSA)
	if err != nil || len(pub) != slhdsa.PublicKeySize {
		t.Fatalf("root_pq SLH-DSA key: %v", err)
	}
	sigs := map[string][]byte{}
	for _, c := range file.Cases {
		if c.Object == nil {
			continue
		}
		domain := trustchain.DomainCert
		if c.Kind == "list" {
			domain = trustchain.DomainRevocation
		}
		m := append([]byte(domain), c.Object.Body...)
		for _, s := range c.Object.Sigs {
			if s.Alg == sigalg.SLHDSASHA2192s && slhdsa.Verify(pub, m, s.Sig) {
				sigs[string(m)] = s.Sig
			}
		}
	}
	return pub, func(m []byte) []byte { return sigs[string(m)] }
}

func TestTrustV2Vectors(t *testing.T) {
	path := filepath.Join("vectors", "trust_v2.json")
	var pub []byte
	var slh slhSigner
	if *updateV2 {
		cb, lb := v2Bodies(allKeys())
		pub, slh = opensslSLH(t, append([]byte(trustchain.DomainCert), cb...), append([]byte(trustchain.DomainRevocation), lb...))
	} else {
		disk, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		pub, slh = fromFile(t, disk)
	}
	v := buildV2(pub, slh)
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if *updateV2 {
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	disk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(disk, b) {
		t.Fatal("vectors/trust_v2.json differs from the generator (run with -update-v2 only for an intended change)")
	}
	var file vectorsV2
	if err := json.Unmarshal(disk, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) != len(v.Cases) {
		t.Fatal("case count")
	}
	for _, c := range file.Cases {
		err := verdict(file.Trust, c)
		switch {
		case c.Expect == "ok" && err != nil:
			t.Errorf("%s: want ok, got %v", c.Name, err)
		case c.Expect == "reject" && err == nil:
			t.Errorf("%s: accepted", c.Name)
		case c.Expect == "reject" && c.Kind != "trust_file" && reasonOf(err) != c.Reason:
			t.Errorf("%s: reason %s, want %s (%v)", c.Name, reasonOf(err), c.Reason, err)
		}
		if c.Detail != nil {
			env, _ := c.Object.Encode()
			if sum(env) != c.Detail["envelope_cbor_sha256"] || h(c.Object.Body) != c.Detail["body_cbor"] {
				t.Errorf("%s: detail does not match object", c.Name)
			}
		}
	}
}
