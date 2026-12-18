// Package spec_test generates and verifies spec/vectors/trust.json
// (spec/trust.md section 11): `go test ./spec -update` rewrites it from fixed
// seeds, `go test ./spec` checks the file byte for byte and replays every
// case's verdict against the reference implementation.
package spec_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
	"github.com/AdmrlOS/edgewire/internal/wirecodec"
)

var update = flag.Bool("update", false, "rewrite spec/vectors/trust.json")

const t0 = int64(1800000000)

// Pinned SHA-256 of every vector file that predates lan.json; trust.md
// section 11 and lan.md section 10 rule 7 require them to stay
// byte-identical (the customer path is unchanged by the LAN work).
var pinned = map[string]string{
	"vectors.json":                 "2856f60d53ffad29acfcc95a4229eb65d6ad7b7262d15fb13927dd084e93d46e",
	"vectors/auth.json":            "b737041c7c59afb16b993044657af3ba4be1e2c55b17992751c2ba590588c04c",
	"vectors/device_open.json":     "ec65b3887ce2bda44a45728456bf3981824c4bda1fa099ede333a0c144e7dd89",
	"vectors/frames.json":          "016b903c4a6e984a7d08e01a40ce46b5efe9ec5a88f44353d29a25c2062f1760",
	"vectors/grant_successor.json": "e72d89936e3f03e04c13a11be07c708377f5fe4611f894588991c87b04f52781",
	"vectors/grant_v3.json":        "a211cd5a1452b3dab50e9c80c55cf57f06ca77b3838dee060a63e93eef9d5374",
	"vectors/lossy.json":           "b5bd3d829f0fdc26cc1c95ce4c081604dea52fa97ad3cd8e0eacb6c964a12292",
	"vectors/reliability.json":     "d4a543fbdfea67f837597076abf7ca24da264445f8f39f654a9b1ab3cd556acb",
	"vectors/usage.json":           "e207619e39f4755ac10600dc14f42c433efed61af571d0b4690b680cbf8180ee",
	"vectors/trust.json":           "3dc6c63f48d80cfaa2298fe6b5692aeeb17210dca28f26fd0e4f1c593b254f52",
}

func TestExistingVectorFilesUnchanged(t *testing.T) {
	for name, want := range pinned {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if got := sum(b); got != want {
			t.Errorf("%s sha256 %s, pinned %s", name, got, want)
		}
	}
}

func h(b []byte) string { return hex.EncodeToString(b) }
func sum(b []byte) string {
	s := sha256.Sum256(b)
	return h(s[:])
}

type seedKey struct {
	Ed25519 string `json:"ed25519_seed"`
	MLDSA65 string `json:"mldsa65_seed"`
	KID     string `json:"kid"`
	k       *identity.Keypair
}

func newSeed(ed, ml byte) seedKey {
	k, err := identity.FromSeeds(bytes.Repeat([]byte{ed}, 32), bytes.Repeat([]byte{ml}, 32))
	if err != nil {
		panic(err)
	}
	return seedKey{Ed25519: h(bytes.Repeat([]byte{ed}, 32)), MLDSA65: h(bytes.Repeat([]byte{ml}, 32)), KID: grant.KID(k.Public()), k: k}
}

type prior struct {
	Kind   string                  `json:"kind"` // cert | list
	Object trustchain.SignedObject `json:"object"`
}

type tcase struct {
	Name      string                   `json:"name"`
	Kind      string                   `json:"kind"` // cert | list | grant | trust_file
	Context   []string                 `json:"context,omitempty"`
	Now       int64                    `json:"now,omitempty"`
	Prior     []prior                  `json:"prior,omitempty"`
	Object    *trustchain.SignedObject `json:"object,omitempty"`
	Grant     *grant.SignedGrant       `json:"signed_grant,omitempty"`
	TrustFile json.RawMessage          `json:"trust_file,omitempty"`
	Detail    map[string]string        `json:"detail,omitempty"`
	Expect    string                   `json:"expect"`
	Reason    string                   `json:"reason,omitempty"`
}

type vectors struct {
	Version string             `json:"version"`
	Keys    map[string]seedKey `json:"keys"`
	Trust   json.RawMessage    `json:"trust"`
	Domains map[string]string  `json:"domains"`
	Cases   []tcase            `json:"cases"`
}

type keys struct{ root, root2, rescue, iss, iss2, legacy seedKey }

func allKeys() keys {
	return keys{newSeed(0x61, 0x62), newSeed(0x63, 0x64), newSeed(0x65, 0x66), newSeed(0x71, 0x72), newSeed(0x73, 0x74), newSeed(0x75, 0x76)}
}

func entry(scope, role string, k seedKey, naf int64) grant.TrustEntry {
	e := grant.NewTrustEntry(scope, k.k.Public())
	e.Role, e.NotAfter = role, naf
	return e
}

// chainTrust is the configuration every chain case runs against: two
// standard roots and one rescue root, no legacy entries.
func chainTrust(k keys) []byte {
	b, _ := json.Marshal([]grant.TrustEntry{entry("standard", "root", k.root, 0), entry("standard", "root", k.root2, 0), entry("rescue", "root", k.rescue, 0)})
	return b
}

func signRaw(k seedKey, domain string, body []byte) trustchain.SignedObject {
	sig, err := k.k.Sign(append([]byte(domain), body...))
	if err != nil {
		panic(err)
	}
	return trustchain.SignedObject{KID: k.KID, Body: body, SigEd25519: sig.Ed25519, SigMLDSA65: sig.MLDSA65}
}

func certBody(c trustchain.IssuerCert) []byte {
	b, err := wirecodec.Marshal(c)
	if err != nil {
		panic(err)
	}
	return b
}

func certOf(subject seedKey, scope string, serial uint64, nbf, exp int64) trustchain.IssuerCert {
	return trustchain.IssuerCert{V: 1, KID: subject.KID, Scope: scope, Pub: subject.k.Public(), Serial: serial, NBF: nbf, EXP: exp}
}

func signedCert(root, subject seedKey, scope string, serial uint64, nbf, exp int64) trustchain.SignedObject {
	return signRaw(root, trustchain.DomainCert, certBody(certOf(subject, scope, serial, nbf, exp)))
}

func signedList(root seedKey, scope string, seq uint64, issued int64, revoked ...trustchain.Revoked) trustchain.SignedObject {
	if revoked == nil {
		revoked = []trustchain.Revoked{}
	}
	o, err := trustchain.SignList(root.k, trustchain.RevocationList{V: 1, Scope: scope, Seq: seq, IssuedAt: issued, EXP: issued + 86400, Revoked: revoked})
	if err != nil {
		panic(err)
	}
	return o
}

func detail(o trustchain.SignedObject, domain string) map[string]string {
	env, _ := o.Encode()
	j, _ := json.Marshal(o)
	return map[string]string{
		"body_cbor": h(o.Body), "body_cbor_len": strconv.Itoa(len(o.Body)), "body_cbor_sha256": sum(o.Body),
		"signed_message_prefix": h([]byte(domain)), "sig_ed25519": h(o.SigEd25519),
		"sig_mldsa65_len": strconv.Itoa(len(o.SigMLDSA65)), "sig_mldsa65_sha256": sum(o.SigMLDSA65),
		"envelope_cbor_sha256": sum(env), "json": string(j),
	}
}

func signedGrant(signer, peer seedKey, nbf, exp int64) grant.SignedGrant {
	g := &grant.Grant{V: grant.Version, Rev: 1, Application: grant.ApplicationWorkloadForward, SID: "ew_00112233445566778899", Org: "11111111-1111-4111-8111-111111111111",
		Dev: "22222222-2222-4222-8222-222222222222", Principal: "user:alice", Scope: grant.ScopeStandard, ClientPub: peer.k.Public(), DevicePub: peer.k.Public(),
		Targets: []string{"http"}, ICEServers: []grant.ICEServer{}, Preset: grant.PresetDefault, Limits: grant.Limits{Mbps: 100, Streams: 256}, Liveness: grant.LivenessEconomy, Overrides: grant.TransportParams{MaxIdleTimeoutMs: 32000}, NBF: nbf, EXP: exp}
	sg, err := grant.NewIssuer(signer.k).Sign(g)
	if err != nil {
		panic(err)
	}
	return sg
}

func ptr(o trustchain.SignedObject) *trustchain.SignedObject { return &o }

func build() vectors {
	k := allKeys()
	std := []string{"standard"}
	good := signedCert(k.root, k.iss, "standard", 1, t0-3600, t0+86400)
	recert := signedCert(k.root2, k.iss, "standard", 2, t0-60, t0+7776000-60)
	list2 := signedList(k.root, "standard", 2, t0-60, trustchain.Revoked{KID: k.iss2.KID, Until: t0 + 7776000}, trustchain.Revoked{KID: k.iss.KID, Until: t0 + 7776000})
	revokeIss := signedList(k.root, "standard", 2, t0-60, trustchain.Revoked{KID: k.iss.KID, Until: t0 + 7776000})
	var unknownBody map[string]any
	wirecodec.Unmarshal(good.Body, &unknownBody)
	unknownBody["extra"] = uint64(1)
	ub, _ := wirecodec.Marshal(unknownBody)
	dup := append([]byte{good.Body[0] + 1}, good.Body[1:]...)
	dup = append(dup, 0x61, 'v', 0x01)
	badKID := certOf(k.iss, "standard", 1, t0-60, t0+600)
	badKID.KID = "0000000000000000"
	rootAsIssuer := certOf(k.root2, "standard", 1, t0-60, t0+600)

	tf := func(es ...grant.TrustEntry) json.RawMessage { b, _ := json.Marshal(es); return b }
	cases := []tcase{
		{Name: "issuer certificate", Kind: "cert", Context: std, Now: t0, Object: ptr(good), Detail: detail(good, trustchain.DomainCert), Expect: "ok"},
		{Name: "re-certification of the same key", Kind: "cert", Context: std, Now: t0, Prior: []prior{{"cert", good}}, Object: ptr(recert), Detail: detail(recert, trustchain.DomainCert), Expect: "ok"},
		{Name: "revocation list with two entries", Kind: "list", Context: std, Now: t0, Object: ptr(list2), Detail: detail(list2, trustchain.DomainRevocation), Expect: "ok"},
		{Name: "trust file with root, legacy issuer and absent role", Kind: "trust_file", Expect: "ok",
			TrustFile: tf(entry("standard", "root", k.root, 0), entry("standard", "issuer", k.legacy, t0+86400), entry("standard", "", k.iss2, 0))},

		{Name: "certificate signed by an issuer key", Kind: "cert", Context: std, Now: t0, Object: ptr(signedCert(k.iss2, k.iss, "standard", 1, t0-60, t0+600)), Expect: "reject", Reason: "unknown_signer"},
		{Name: "certificate under edgewire-grant", Kind: "cert", Context: std, Now: t0, Object: ptr(signRaw(k.root, grant.Domain, good.Body)), Expect: "reject", Reason: "signature"},
		{Name: "grant signed by a root key", Kind: "grant", Context: std, Now: t0, Grant: ptr2(signedGrant(k.root, k.iss2, t0-60, t0+600)), Expect: "reject", Reason: "grant_unknown"},
		{Name: "rescue certificate in a customer context", Kind: "cert", Context: std, Now: t0, Object: ptr(signedCert(k.rescue, k.iss, "rescue", 1, t0-60, t0+600)), Expect: "reject", Reason: "scope_excluded"},
		{Name: "certificate scope not the root's", Kind: "cert", Now: t0, Object: ptr(signRaw(k.root, trustchain.DomainCert, certBody(certOf(k.iss, "rescue", 1, t0-60, t0+600)))), Expect: "reject", Reason: "bounds"},
		{Name: "exp - nbf = MAXCERT + 1", Kind: "cert", Context: std, Now: t0, Object: ptr(signRaw(k.root, trustchain.DomainCert, certBody(certOf(k.iss, "standard", 1, t0-60, t0-60+7776001)))), Expect: "reject", Reason: "bounds"},
		{Name: "certificate expired by 31 s", Kind: "cert", Context: std, Now: t0 + 86400 + 31, Object: ptr(good), Expect: "reject", Reason: "expired"},
		{Name: "certificate not yet valid by 31 s", Kind: "cert", Context: std, Now: t0 - 3600 - 31, Object: ptr(good), Expect: "reject", Reason: "not_yet_valid"},
		{Name: "unknown body key", Kind: "cert", Context: std, Now: t0, Object: ptr(signRaw(k.root, trustchain.DomainCert, ub)), Expect: "reject", Reason: "malformed"},
		{Name: "duplicate body key", Kind: "cert", Context: std, Now: t0, Object: ptr(signRaw(k.root, trustchain.DomainCert, dup)), Expect: "reject", Reason: "malformed"},
		{Name: "kid != KID(pub)", Kind: "cert", Context: std, Now: t0, Object: ptr(signRaw(k.root, trustchain.DomainCert, certBody(badKID))), Expect: "reject", Reason: "bounds"},
		{Name: "revoked kid", Kind: "cert", Context: std, Now: t0, Prior: []prior{{"list", revokeIss}}, Object: ptr(good), Expect: "reject", Reason: "revoked"},
		{Name: "certificate kid equal to a root kid", Kind: "cert", Context: std, Now: t0, Object: ptr(signRaw(k.root, trustchain.DomainCert, certBody(rootAsIssuer))), Expect: "reject", Reason: "root_kid"},
		{Name: "list with seq below stored", Kind: "list", Context: std, Now: t0, Prior: []prior{{"list", list2}}, Object: ptr(signedList(k.root, "standard", 1, t0-30)), Expect: "reject", Reason: "rollback"},
		{Name: "equal seq different bytes", Kind: "list", Context: std, Now: t0, Prior: []prior{{"list", list2}}, Object: ptr(signedList(k.root2, "standard", 2, t0-30)), Expect: "reject", Reason: "root_misuse"},
		{Name: "expired list", Kind: "list", Context: std, Now: t0, Object: ptr(signedList(k.root, "standard", 3, t0-86400-31)), Expect: "reject", Reason: "expired"},
		{Name: "list naming a root", Kind: "list", Context: std, Now: t0, Object: ptr(signedList(k.root, "standard", 3, t0-30, trustchain.Revoked{KID: k.root2.KID, Until: t0 + 600})), Expect: "reject", Reason: "root_kid"},
		{Name: "grant whose exp exceeds its certificate exp", Kind: "grant", Context: std, Now: t0, Prior: []prior{{"cert", signedCert(k.root, k.iss, "standard", 3, t0-60, t0+600)}},
			Grant: ptr2(signedGrant(k.iss, k.iss2, t0-60, t0+601)), Expect: "reject", Reason: "grant_invalid"},
		{Name: "grant at its certificate exp", Kind: "grant", Context: std, Now: t0, Prior: []prior{{"cert", signedCert(k.root, k.iss, "standard", 3, t0-60, t0+600)}},
			Grant: ptr2(signedGrant(k.iss, k.iss2, t0-60, t0+600)), Expect: "ok"},
		{Name: "trust file with 3 roots in a scope", Kind: "trust_file", Expect: "reject", Reason: "trust_file",
			TrustFile: tf(entry("standard", "root", k.root, 0), entry("standard", "root", k.root2, 0), entry("standard", "root", k.iss, 0))},
		{Name: "trust file with a KID twice", Kind: "trust_file", Expect: "reject", Reason: "trust_file",
			TrustFile: tf(entry("standard", "root", k.root, 0), entry("standard", "", k.root, 0))},
		{Name: "trust file with unknown role", Kind: "trust_file", Expect: "reject", Reason: "trust_file", TrustFile: tf(entry("standard", "admin", k.root, 0))},
		{Name: "trust file empty array", Kind: "trust_file", Expect: "reject", Reason: "trust_file", TrustFile: json.RawMessage(`[]`)},
	}
	return vectors{Version: "3.0", Trust: chainTrust(k), Cases: cases,
		Keys:    map[string]seedKey{"root": k.root, "root2": k.root2, "rescue_root": k.rescue, "issuer": k.iss, "issuer2": k.iss2, "legacy": k.legacy},
		Domains: map[string]string{"cert": h([]byte(trustchain.DomainCert)), "revocation": h([]byte(trustchain.DomainRevocation))}}
}

func ptr2(s grant.SignedGrant) *grant.SignedGrant { return &s }

var reasons = []struct {
	name string
	err  error
}{
	{"malformed", trustchain.ErrMalformed}, {"unknown_signer", trustchain.ErrUnknownSigner}, {"scope_excluded", trustchain.ErrScopeExcluded},
	{"signature", trustchain.ErrSignature}, {"bounds", trustchain.ErrBounds}, {"not_yet_valid", trustchain.ErrNotYetValid},
	{"expired", trustchain.ErrExpired}, {"root_kid", trustchain.ErrRootKID}, {"revoked", trustchain.ErrRevoked},
	{"rollback", trustchain.ErrRollback}, {"root_misuse", trustchain.ErrRootMisuse},
	{"grant_invalid", grant.ErrInvalid}, {"grant_unknown", grant.ErrUnknown},
}

func reasonOf(err error) string {
	for _, r := range reasons {
		if errors.Is(err, r.err) {
			return r.name
		}
	}
	return "other: " + err.Error()
}

// verdict replays one case against a fresh chain built from trust.
func verdict(trust []byte, c tcase) error {
	if c.Kind == "trust_file" {
		if _, err := grant.ParseTrustConfig(c.TrustFile); err != nil {
			return errors.New("trust_file")
		}
		return nil
	}
	cfg, err := grant.ParseTrustConfig(trust)
	if err != nil {
		return err
	}
	now := time.Unix(c.Now, 0)
	ch, err := trustchain.New(cfg, trustchain.Options{Scopes: c.Context, Now: func() time.Time { return now }})
	if err != nil {
		return err
	}
	for _, p := range c.Prior {
		var err error
		if p.Kind == "cert" {
			_, err = ch.InstallCert(p.Object, now)
		} else {
			err = ch.AcceptList(p.Object, now)
		}
		if err != nil {
			return errors.New("prior failed: " + err.Error())
		}
	}
	switch c.Kind {
	case "cert":
		_, err = ch.InstallCert(*c.Object, now)
	case "list":
		err = ch.AcceptList(*c.Object, now)
	case "grant":
		_, err = ch.Store().Verify(*c.Grant)
	default:
		err = errors.New("unknown kind " + c.Kind)
	}
	return err
}

func TestTrustVectors(t *testing.T) {
	v := build()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	path := filepath.Join("vectors", "trust.json")
	if *update {
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	disk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(disk, b) {
		t.Fatal("vectors/trust.json differs from the generator (run go test ./spec -update only for an intended change)")
	}
	// Replay the file as an independent implementation would.
	var file vectors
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
			if got := sum(c.Object.Body); got != c.Detail["body_cbor_sha256"] || h(c.Object.Body) != c.Detail["body_cbor"] {
				t.Errorf("%s: detail does not match object", c.Name)
			}
		}
	}
}
