package spec_test

// spec/vectors/identity_v2.json (spec/grant.md section 1.3): object versions
// for ML-DSA-87 identity keys. `go test ./spec -update` rewrites it from
// fixed seeds; `go test ./spec` checks it byte for byte and replays every
// verdict against the reference implementation. TestOldVerifierRefusesNewObjects
// pins what a verifier of the previous versions does with each new object.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/lanauth"
	"github.com/AdmrlOS/edgewire/internal/lancred"
	"github.com/AdmrlOS/edgewire/internal/session"
	"github.com/AdmrlOS/edgewire/internal/sigalg"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
	"github.com/AdmrlOS/edgewire/internal/wirecodec"
)

const usageDomain = "admrl-edgewire-usage"

// idKey is an identity key from fixed seeds with every encoding and derived
// value of spec/grant.md section 1.3.
type idKey struct {
	Alg              string `json:"alg"`
	Ed25519Seed      string `json:"ed25519_seed"`
	PQSeed           string `json:"pq_seed"`
	Ed25519Pub       string `json:"ed25519_pub"`
	PQPub            string `json:"pq_pub"`
	LegacyCBOR       string `json:"public_key_cbor_legacy,omitempty"`
	TaggedCBOR       string `json:"public_key_cbor_tagged"`
	TaggedJSON       string `json:"public_key_json_tagged"`
	FingerprintInput string `json:"fingerprint_input_prefix"`
	Fingerprint      string `json:"fingerprint"`
	IdentityHash     string `json:"identity_hash"`
	KID              string `json:"kid"`
	k                *identity.Keypair
}

func newIDKey(alg string, ed, pq byte) idKey {
	k, err := identity.FromSeedsAlg(alg, bytes.Repeat([]byte{ed}, 32), bytes.Repeat([]byte{pq}, 32))
	if err != nil {
		panic(err)
	}
	p := k.Public()
	tagged := p.TaggedForm()
	j, _ := json.Marshal(tagged)
	fp, hash := identity.Fingerprint(p), identity.Hash(p)
	prefix := append(append(append(append([]byte(identity.FingerprintDomain), 0), p.Ed25519...), alg...), 0)
	out := idKey{Alg: alg, Ed25519Seed: h(bytes.Repeat([]byte{ed}, 32)), PQSeed: h(bytes.Repeat([]byte{pq}, 32)), Ed25519Pub: h(p.Ed25519), PQPub: h(p.PQBytes()),
		TaggedCBOR: h(cborOf(tagged)), TaggedJSON: string(j), FingerprintInput: h(prefix), Fingerprint: h(fp[:]), IdentityHash: h(hash[:]), KID: identity.KeyID(p), k: k}
	if !p.Tagged() {
		out.LegacyCBOR = h(cborOf(p))
	}
	return out
}

func (k idKey) keypair() (*identity.Keypair, error) {
	return identity.FromSeedsAlg(k.Alg, hexb(k.Ed25519Seed), hexb(k.PQSeed))
}

type idCase struct {
	Name   string                   `json:"name"`
	Kind   string                   `json:"kind"` // grant | auth | device_cert | lan_cred | lan_auth | usage
	Now    int64                    `json:"now,omitempty"`
	Grant  *grant.SignedGrant       `json:"signed_grant,omitempty"`
	Object *trustchain.SignedObject `json:"object,omitempty"`
	Signer string                   `json:"signer,omitempty"`
	Detail map[string]string        `json:"detail,omitempty"`
	Expect string                   `json:"expect"`
	Reason string                   `json:"reason,omitempty"`
}

type idVectors struct {
	Version    string                  `json:"version"`
	Note       string                  `json:"note"`
	Keys       map[string]idKey        `json:"keys"`
	Issuer     seedKey                 `json:"issuer"`
	GrantTrust json.RawMessage         `json:"grant_trust"`
	LANTrust   json.RawMessage         `json:"lan_trust"`
	LANKeys    map[string]any          `json:"lan_keys"`
	IssuerIC   trustchain.SignedObject `json:"issuer_cert"`
	AuthInputs map[string]string       `json:"auth_inputs"`
	Domains    map[string]string       `json:"domains"`
	Cases      []idCase                `json:"cases"`
}

func idKeys() map[string]idKey {
	return map[string]idKey{
		"device87": newIDKey(sigalg.MLDSA87, 0x31, 0x33),
		"client87": newIDKey(sigalg.MLDSA87, 0x21, 0x23),
		"client65": newIDKey(sigalg.MLDSA65, 0x21, 0x22),
		"device65": newIDKey(sigalg.MLDSA65, 0x31, 0x32),
	}
}

const idSID = "ew_00112233445566778899"

func grantV5(client, device identity.PublicKey) *grant.Grant {
	return &grant.Grant{V: grant.Version, Rev: 1, Application: grant.ApplicationWorkloadForward, SID: idSID, Org: lanOrg, Dev: lanDev, Principal: "user:alice", Scope: grant.ScopeStandard,
		ClientPub: client, DevicePub: device, Targets: []string{"http"}, ICEServers: []grant.ICEServer{}, Preset: grant.PresetDefault,
		Limits: grant.Limits{Mbps: 100, Streams: 256}, Liveness: grant.LivenessEconomy, Overrides: grant.TransportParams{MaxIdleTimeoutMs: 32000}, NBF: t0 - 60, EXP: t0 + 600}
}

func signGrant(iss seedKey, g *grant.Grant) grant.SignedGrant {
	sg, err := grant.NewIssuer(iss.k).Sign(g)
	if err != nil {
		panic(err)
	}
	return sg
}

// rawGrant signs an edited grant map without issuer-side validation.
func rawGrant(iss seedKey, base []byte, f func(map[string]any)) grant.SignedGrant {
	var m map[string]any
	if err := wirecodec.Unmarshal(base, &m); err != nil {
		panic(err)
	}
	f(m)
	sg, err := grant.NewIssuer(iss.k).SignRaw(cborOf(m))
	if err != nil {
		panic(err)
	}
	return sg
}

func grantDetail(sg grant.SignedGrant) map[string]string {
	return map[string]string{"grant_cbor": h(sg.Grant), "grant_cbor_len": strconv.Itoa(len(sg.Grant)), "grant_cbor_sha256": sum(sg.Grant),
		"signed_message_prefix": h([]byte(grant.Domain)), "sig_ed25519": h(sg.SigEd), "sig_mldsa65_sha256": sum(sg.SigMLDSA)}
}

func authIn() identity.AuthInput {
	exp := make([]byte, 64)
	for i := range exp {
		exp[i] = byte(i)
	}
	return identity.AuthInput{SID: idSID, LocalSPKI: bytes.Repeat([]byte{0x42}, 44), PeerSPKI: bytes.Repeat([]byte{0x41}, 44), Exporter: exp}
}

// authFor is the Auth of role signed by k over grant bytes g; client SPKI
// 0x42.., device SPKI 0x41...
func authFor(k *identity.Keypair, role identity.Role, g []byte) (identity.Auth, []byte) {
	in := authIn()
	in.Role, in.Grant = role, g
	if role == identity.RoleDevice {
		in.LocalSPKI, in.PeerSPKI = in.PeerSPKI, in.LocalSPKI
	}
	a, err := identity.BuildAuth(k, in)
	if err != nil {
		panic(err)
	}
	msg, _ := in.Bytes()
	return a, msg
}

func authDetail(a identity.Auth, msg []byte) map[string]string {
	var frame bytes.Buffer
	if err := session.WriteFrame(&frame, session.Msg{T: session.MsgAuth, Auth: &a}); err != nil {
		panic(err)
	}
	d := map[string]string{"role": string(a.Role), "auth_cbor": h(cborOf(a)), "auth_frame_sha256": sum(frame.Bytes()), "message": h(msg), "message_sha256": sum(msg), "sig_ed25519": h(a.Ed25519)}
	if a.PQ != nil {
		d["sig_pq_alg"], d["sig_pq_kid"], d["sig_pq_len"], d["sig_pq_sha256"] = a.PQ.Alg, a.PQ.KID, strconv.Itoa(len(a.PQ.Sig)), sum(a.PQ.Sig)
	} else {
		d["sig_mldsa65_len"], d["sig_mldsa65_sha256"] = strconv.Itoa(len(a.MLDSA65)), sum(a.MLDSA65)
	}
	return d
}

// usageRecord is the v2 usage record of spec/wire.md section 11.2.
type usageRecord struct {
	V           uint64       `cbor:"v" json:"v"`
	SID         string       `cbor:"sid" json:"sid"`
	Org         string       `cbor:"org" json:"org"`
	Dev         string       `cbor:"dev" json:"dev"`
	Seq         uint64       `cbor:"seq" json:"seq"`
	WindowStart int64        `cbor:"window_start" json:"window_start"`
	WindowEnd   int64        `cbor:"window_end" json:"window_end"`
	Bytes       []usageBytes `cbor:"bytes" json:"bytes"`
	Final       bool         `cbor:"final" json:"final"`
}

type usageBytes struct {
	Kind string `cbor:"kind" json:"kind"`
	Dir  string `cbor:"dir" json:"dir"`
	N    uint64 `cbor:"n" json:"n"`
}

type usageSig struct {
	Ed25519 []byte      `json:"sig_ed25519"`
	MLDSA65 []byte      `json:"sig_mldsa65,omitempty"`
	PQ      *sigalg.Sig `json:"sig_pq,omitempty"`
}

func usageCase(name string, k *identity.Keypair, domain string, rec usageRecord, expect string) idCase {
	body := cborOf(rec)
	msg := append([]byte(domain), body...)
	s, err := k.Sign(msg)
	if err != nil {
		panic(err)
	}
	j, _ := json.Marshal(struct {
		usageRecord
		Sig usageSig `json:"sig"`
	}{rec, usageSig{Ed25519: s.Ed25519, MLDSA65: s.MLDSA65, PQ: s.PQ}})
	return idCase{Name: name, Kind: "usage", Signer: "device87", Expect: expect, Reason: map[bool]string{true: "", false: "signature"}[expect == "ok"],
		Detail: map[string]string{"record_json": string(j), "record_cbor": h(body), "domain": domain, "message_sha256": sum(msg)}}
}

func buildIdentityV2() idVectors {
	k := allKeys()
	ids := idKeys()
	lk := lanAllKeys()
	d87, c87, c65 := ids["device87"], ids["client87"], ids["client65"]

	mixedV5 := signGrant(k.iss, grantV5(c65.k.Public(), d87.k.Public()))
	allV5 := signGrant(k.iss, grantV5(c87.k.Public(), d87.k.Public()))
	v3 := signGrant(k.iss, grantV5(c65.k.Public(), ids["device65"].k.Public()))
	legacyClient := rawGrant(k.iss, mixedV5.Grant, func(m map[string]any) {
		cp := m["client_pub"].(map[any]any)
		m["client_pub"] = map[string]any{"ed25519": cp["ed25519"], "mldsa65": cp["pq"].(map[any]any)["key"]}
	})
	taggedV3 := rawGrant(k.iss, mixedV5.Grant, func(m map[string]any) { m["v"] = uint64(3) })
	bothForms := rawGrant(k.iss, mixedV5.Grant, func(m map[string]any) { m["device_pub"].(map[any]any)["mldsa65"] = hexb(ids["device65"].PQPub) })
	slh := rawGrant(k.iss, mixedV5.Grant, func(m map[string]any) {
		m["device_pub"].(map[any]any)["pq"].(map[any]any)["alg"] = sigalg.SLHDSASHA2192s
	})
	v6 := rawGrant(k.iss, mixedV5.Grant, func(m map[string]any) { m["v"] = uint64(6) })
	v4 := rawGrant(k.iss, mixedV5.Grant, func(m map[string]any) { m["v"] = uint64(4) })

	devAuth, devMsg := authFor(d87.k, identity.RoleDevice, mixedV5.Grant)
	cliAuth, cliMsg := authFor(c65.k, identity.RoleClient, mixedV5.Grant)
	cli87Auth, cli87Msg := authFor(c87.k, identity.RoleClient, allV5.Grant)
	noPQ := devAuth
	noPQ.MLDSA65, noPQ.PQ = devAuth.PQ.Sig, nil
	badKID := devAuth
	pq := *devAuth.PQ
	pq.KID = c87.KID
	badKID.PQ = &pq

	// LAN: version 2 bodies under the lan.json chain (root2 certifies the issuer).
	ic := lanIC(lk)
	iss, err := lancred.NewIssuer(lk.iss.k, ic)
	if err != nil {
		panic(err)
	}
	must := func(o trustchain.SignedObject, err error) trustchain.SignedObject {
		if err != nil {
			panic(err)
		}
		return o
	}
	cert := must(iss.SignCert(devCertBody(lk, func(c *lancred.DeviceCert) { c.DevicePub = d87.k.Public() })))
	cred := must(iss.SignCred(credBody(lk, func(c *lancred.Credential) { c.HolderPub = c87.k.Public() })))
	certV1Tagged := signRaw(lk.iss, lancred.DomainDeviceCert, mutate(cert.Body, func(m map[string]any) { m["v"] = uint64(1) }))
	credV3 := signRaw(lk.iss, lancred.DomainCredential, mutate(must(iss.SignCred(credBody(lk, nil))).Body, func(m map[string]any) { m["v"] = uint64(3) }))
	sid, _ := lanSID()
	ci, di := authInputs(lk, cred.Body, cert.Body, sid)
	lanDevAuth, err := lanauth.Build(d87.k, di, nil, (*lanauth.Object)(&cert), lanauth.Object(ic))
	if err != nil {
		panic(err)
	}
	lanCliAuth, err := lanauth.Build(c87.k, ci, (*lanauth.Object)(&cred), nil, lanauth.Object(ic))
	if err != nil {
		panic(err)
	}
	lanAuthDetail := func(a lanauth.LANAuth, in lanauth.Input) map[string]string {
		msg, _ := in.Bytes()
		return map[string]string{"role": string(a.Role), "lan_auth_cbor_sha256": sum(cborOf(a)), "message": h(msg), "sig_ed25519": h(a.SigEd25519),
			"sig_pq_alg": a.SigPQ.Alg, "sig_pq_kid": a.SigPQ.KID, "sig_pq_sha256": sum(a.SigPQ.Sig), "lan_auth_cbor": h(cborOf(a))}
	}

	rec := usageRecord{V: 2, SID: idSID, Org: lanOrg, Dev: lanDev, Seq: 0, WindowStart: t0, WindowEnd: t0 + 60,
		Bytes: []usageBytes{{"direct", "rx", 1000}, {"relay_udp", "tx", 7}}, Final: false}

	cases := []idCase{
		{Name: "grant v5: ML-DSA-65 client, ML-DSA-87 device", Kind: "grant", Now: t0, Grant: &mixedV5, Detail: grantDetail(mixedV5), Expect: "ok"},
		{Name: "grant v5: ML-DSA-87 client and device", Kind: "grant", Now: t0, Grant: &allV5, Detail: grantDetail(allV5), Expect: "ok"},
		{Name: "grant v3 from the same issuer for ML-DSA-65 keys (unchanged form)", Kind: "grant", Now: t0, Grant: &v3, Expect: "ok"},
		{Name: "grant v5 with a legacy-form client_pub", Kind: "grant", Now: t0, Grant: &legacyClient, Expect: "reject", Reason: "grant_invalid"},
		{Name: "grant v3 with tagged keys", Kind: "grant", Now: t0, Grant: &taggedV3, Expect: "reject", Reason: "grant_invalid"},
		{Name: "grant v5 with device_pub in both forms", Kind: "grant", Now: t0, Grant: &bothForms, Expect: "reject", Reason: "grant_invalid"},
		{Name: "grant v5 with an SLH-DSA device key", Kind: "grant", Now: t0, Grant: &slh, Expect: "reject", Reason: "grant_invalid"},
		{Name: "grant v4 (never a customer version)", Kind: "grant", Now: t0, Grant: &v4, Expect: "reject", Reason: "version"},
		{Name: "grant v6 (unknown version)", Kind: "grant", Now: t0, Grant: &v6, Expect: "reject", Reason: "version"},

		{Name: "auth v2: ML-DSA-87 device under grant v5", Kind: "auth", Signer: "device87", Detail: authDetail(devAuth, devMsg), Expect: "ok"},
		{Name: "auth v1: ML-DSA-65 client under grant v5", Kind: "auth", Signer: "client65", Detail: authDetail(cliAuth, cliMsg), Expect: "ok"},
		{Name: "auth v2: ML-DSA-87 client under grant v5", Kind: "auth", Signer: "client87", Detail: authDetail(cli87Auth, cli87Msg), Expect: "ok"},
		{Name: "auth v1 form from an ML-DSA-87 device", Kind: "auth", Signer: "device87", Detail: authDetail(noPQ, devMsg), Expect: "reject", Reason: "signature"},
		{Name: "auth v2 whose sig_pq names another kid", Kind: "auth", Signer: "device87", Detail: authDetail(badKID, devMsg), Expect: "reject", Reason: "signature"},

		{Name: "device certificate v2 (ML-DSA-87 device)", Kind: "device_cert", Now: t0, Object: &cert, Detail: lanDetail(cert, lancred.DomainDeviceCert), Expect: "ok"},
		{Name: "LAN credential v2 (ML-DSA-87 holder)", Kind: "lan_cred", Now: t0, Object: &cred, Detail: lanDetail(cred, lancred.DomainCredential), Expect: "ok"},
		{Name: "device certificate v1 with a tagged key", Kind: "device_cert", Now: t0, Object: &certV1Tagged, Expect: "reject", Reason: "malformed"},
		{Name: "LAN credential v3 (unknown version, legacy-form key)", Kind: "lan_cred", Now: t0, Object: &credV3, Expect: "reject", Reason: "version"},
		{Name: "lan_auth v2 device", Kind: "lan_auth", Signer: "device87", Detail: lanAuthDetail(lanDevAuth, di), Expect: "ok"},
		{Name: "lan_auth v2 client", Kind: "lan_auth", Signer: "client87", Detail: lanAuthDetail(lanCliAuth, ci), Expect: "ok"},

		usageCase("usage record signed by an ML-DSA-87 device (sig_pq)", d87.k, usageDomain, rec, "ok"),
		usageCase("usage record with sig_pq under the retired domain", d87.k, "edgewire-usage-v1", rec, "reject"),
	}
	grantTrust, _ := json.Marshal([]grant.TrustEntry{entry("standard", "", k.iss, 0)})
	in := authIn()
	return idVectors{Version: "identity-v2-1", Keys: ids, Issuer: k.iss, GrantTrust: grantTrust, LANTrust: chainTrust(lk.keys), IssuerIC: ic, Cases: cases,
		LANKeys: map[string]any{"root": lk.root, "root2": lk.root2, "issuer": lk.iss},
		Note: "fingerprint = SHA-256(fingerprint_input_prefix || pq_pub); kid and identity_hash are the first form (SHA-256(ed25519 || mldsa65)) for ML-DSA-65 keys and the fingerprint for every other algorithm; " +
			"grant v5 and LAN bodies v2 carry every key in the tagged form {ed25519, pq: {alg, key}}; envelopes and issuer signatures are unchanged (ML-DSA-65 issuer); " +
			"auth message layout as auth.json with client SPKI 0x42 x 44 and device SPKI 0x41 x 44; lan_auth inputs as lan.json",
		AuthInputs: map[string]string{"sid": idSID, "client_spki": h(in.LocalSPKI), "device_spki": h(in.PeerSPKI), "exporter": h(in.Exporter)},
		Domains: map[string]string{"fingerprint": h([]byte(identity.FingerprintDomain)), "grant": h([]byte(grant.Domain)), "auth": h([]byte(identity.AuthDomain)),
			"device_cert": h([]byte(lancred.DomainDeviceCert)), "lan_cred": h([]byte(lancred.DomainCredential)), "lan_auth": h([]byte(lanauth.Domain)), "usage": h([]byte(usageDomain))}}
}

func idReasonOf(err error) string {
	switch {
	case errors.Is(err, grant.ErrUnsupportedVersion):
		return "version"
	case errors.Is(err, errAuthSig):
		return "signature"
	}
	return lanReasonOf(err)
}

func idVerdict(file idVectors, c idCase) error {
	now := time.Unix(c.Now, 0)
	signer := func() (*identity.Keypair, error) { return file.Keys[c.Signer].keypair() }
	switch c.Kind {
	case "grant":
		ts, err := grant.ParseTrustJSON(file.GrantTrust)
		if err != nil {
			return err
		}
		ts.Now = func() time.Time { return now }
		_, err = ts.Verify(*c.Grant)
		return err
	case "auth":
		k, err := signer()
		if err != nil {
			return err
		}
		var a identity.Auth
		if err := wirecodec.Unmarshal(hexb(c.Detail["auth_cbor"]), &a); err != nil {
			return err
		}
		if identity.Verify(k.Public(), hexb(c.Detail["message"]), a.Signature) != nil {
			return errAuthSig
		}
		return nil
	case "lan_auth":
		k, err := signer()
		if err != nil {
			return err
		}
		var a lanauth.LANAuth
		if err := wirecodec.Unmarshal(hexb(c.Detail["lan_auth_cbor"]), &a); err != nil {
			return err
		}
		if identity.Verify(k.Public(), hexb(c.Detail["message"]), identity.Signature{Ed25519: a.SigEd25519, MLDSA65: a.SigMLDSA65, PQ: a.SigPQ}) != nil {
			return errAuthSig
		}
		return nil
	case "usage":
		k, err := signer()
		if err != nil {
			return err
		}
		var r struct {
			usageRecord
			Sig usageSig `json:"sig"`
		}
		if err := json.Unmarshal([]byte(c.Detail["record_json"]), &r); err != nil {
			return err
		}
		body := cborOf(r.usageRecord)
		if h(body) != c.Detail["record_cbor"] {
			return errors.New("record cbor")
		}
		// The verifier fixes the domain; the file's domain is what was signed.
		if identity.Verify(k.Public(), append([]byte(usageDomain), body...), identity.Signature{Ed25519: r.Sig.Ed25519, MLDSA65: r.Sig.MLDSA65, PQ: r.Sig.PQ}) != nil {
			return errAuthSig
		}
		return nil
	}
	cfg, err := grant.ParseTrustConfig(file.LANTrust)
	if err != nil {
		return err
	}
	ch, err := trustchain.New(cfg, trustchain.Options{Scopes: []string{"standard"}, Now: func() time.Time { return now }})
	if err != nil {
		return err
	}
	ic := file.IssuerIC
	switch c.Kind {
	case "device_cert":
		_, err = lancred.VerifyDeviceCert(ch, *c.Object, &ic, now)
	case "lan_cred":
		_, _, err = lancred.VerifyCredential(ch, *c.Object, &ic, now)
	default:
		err = errors.New("unknown kind " + c.Kind)
	}
	return err
}

func TestIdentityV2Vectors(t *testing.T) {
	v := buildIdentityV2()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	path := filepath.Join("vectors", "identity_v2.json")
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
		t.Fatal("vectors/identity_v2.json differs from the generator (run go test ./spec -update only for an intended change)")
	}
	var file idVectors
	if err := json.Unmarshal(disk, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) != len(v.Cases) {
		t.Fatal("case count")
	}
	for _, c := range file.Cases {
		err := idVerdict(file, c)
		switch {
		case c.Expect == "ok" && err != nil:
			t.Errorf("%s: want ok, got %v", c.Name, err)
		case c.Expect == "reject" && err == nil:
			t.Errorf("%s: accepted", c.Name)
		case c.Expect == "reject" && idReasonOf(err) != c.Reason:
			t.Errorf("%s: reason %s, want %s (%v)", c.Name, idReasonOf(err), c.Reason, err)
		}
	}
	// Key encodings and derived values, recomputed from the layout.
	for name, k := range file.Keys {
		pub, _ := hex.DecodeString(k.PQPub)
		fp := sha256.Sum256(append(hexb(k.FingerprintInput), pub...))
		if h(fp[:]) != k.Fingerprint {
			t.Errorf("%s: fingerprint", name)
		}
		first := sha256.Sum256(append(hexb(k.Ed25519Pub), pub...))
		want := fp
		if k.Alg == sigalg.MLDSA65 {
			want = first
		}
		if k.IdentityHash != h(want[:]) || k.KID != h(want[:8]) {
			t.Errorf("%s: identity hash or kid", name)
		}
		var j struct {
			Ed25519 []byte `json:"ed25519"`
			PQ      struct {
				Alg string `json:"alg"`
				Key []byte `json:"key"`
			} `json:"pq"`
		}
		if json.Unmarshal([]byte(k.TaggedJSON), &j) != nil || h(j.Ed25519) != k.Ed25519Pub || j.PQ.Alg != k.Alg || h(j.PQ.Key) != k.PQPub {
			t.Errorf("%s: tagged json", name)
		}
	}
	// Auth messages follow the auth.json layout.
	for _, c := range file.Cases {
		if c.Kind != "auth" {
			continue
		}
		msg := hexb(c.Detail["message"])
		if !bytes.HasPrefix(msg, []byte(identity.AuthDomain+c.Detail["role"]+idSID)) || len(msg) != len(identity.AuthDomain)+len(c.Detail["role"])+len(idSID)+96+64 {
			t.Errorf("%s: auth layout", c.Name)
		}
	}
}

// The ML-DSA-87 public key of the vectors equals what OpenSSL derives from the
// same seed (recorded when the file was made; see REPORT).
func TestIdentityV2KeySizes(t *testing.T) {
	for name, k := range idKeys() {
		want := map[string]int{sigalg.MLDSA65: 1952, sigalg.MLDSA87: 2592}[k.Alg]
		if len(hexb(k.PQPub)) != want || len(hexb(k.Ed25519Pub)) != 32 {
			t.Errorf("%s: sizes", name)
		}
	}
}

// --- Previous-version verifier (pinned) ---
//
// oldPub, oldGrant, oldCert and oldCred are the decoding rules of the
// verifiers before grant v5 and LAN body v2 (commit ad4b408): exactly these
// keys, strict CBOR, v == 3 or v == 1, public keys {ed25519, mldsa65} of
// 32 and 1952 bytes, and Auth and LANAuth verified with sig_mldsa65 under
// ML-DSA-65. The test pins that each new object is refused by them, never
// read as a valid old object.

type oldPub struct {
	Ed25519 []byte `cbor:"ed25519"`
	MLDSA65 []byte `cbor:"mldsa65"`
}

func (p oldPub) ok() bool { return len(p.Ed25519) == 32 && len(p.MLDSA65) == 1952 }

type oldGrant struct {
	V           int                   `cbor:"v"`
	Rev         uint64                `cbor:"rev"`
	Application string                `cbor:"application"`
	SID         string                `cbor:"sid"`
	Org         string                `cbor:"org"`
	Dev         string                `cbor:"dev"`
	Principal   string                `cbor:"principal"`
	Scope       string                `cbor:"scope"`
	ClientPub   oldPub                `cbor:"client_pub"`
	DevicePub   oldPub                `cbor:"device_pub"`
	Targets     []string              `cbor:"targets"`
	Paths       grant.Paths           `cbor:"paths"`
	ICEServers  []grant.ICEServer     `cbor:"ice_servers"`
	Preset      string                `cbor:"preset"`
	Overrides   grant.TransportParams `cbor:"overrides"`
	Limits      grant.Limits          `cbor:"limits"`
	Liveness    grant.Liveness        `cbor:"liveness"`
	NBF         int64                 `cbor:"nbf"`
	EXP         int64                 `cbor:"exp"`
}

type oldCert struct {
	V         uint64 `cbor:"v"`
	Dev       string `cbor:"dev"`
	Org       string `cbor:"org"`
	Fleet     string `cbor:"fleet"`
	DevicePub oldPub `cbor:"device_pub"`
	Disc      []byte `cbor:"disc"`
	LANPort   uint64 `cbor:"lan_port"`
	Scope     string `cbor:"scope"`
	NBF       int64  `cbor:"nbf"`
	EXP       int64  `cbor:"exp"`
}

type oldCred struct {
	V           uint64         `cbor:"v"`
	ID          string         `cbor:"id"`
	Application string         `cbor:"application"`
	Org         string         `cbor:"org"`
	Principal   string         `cbor:"principal"`
	Scope       string         `cbor:"scope"`
	HolderPub   oldPub         `cbor:"holder_pub"`
	Devs        []string       `cbor:"devs"`
	Fleets      []string       `cbor:"fleets"`
	Targets     []string       `cbor:"targets"`
	Preset      string         `cbor:"preset"`
	Limits      lancred.Limits `cbor:"limits"`
	NBF         int64          `cbor:"nbf"`
	EXP         int64          `cbor:"exp"`
}

type oldAuth struct {
	Role    string `cbor:"role"`
	Ed25519 []byte `cbor:"sig_ed25519"`
	MLDSA65 []byte `cbor:"sig_mldsa65"`
}

// oldAccepts reports whether the previous rules would accept body b as an
// object of kind (before signature checks, which need a key they cannot
// parse anyway).
func oldAccepts(kind string, b []byte) bool {
	switch kind {
	case "grant":
		if v, ok := grant.PeekVersion(b); !ok || v != 3 { // spec/wire.md section 10: UNSUPPORTED
			return false
		}
		var g oldGrant
		return wirecodec.UnmarshalStrict(b, &g) == nil && g.V == 3 && g.ClientPub.ok() && g.DevicePub.ok()
	case "device_cert":
		var c oldCert
		return wirecodec.UnmarshalStrict(b, &c) == nil && c.V == 1 && c.DevicePub.ok()
	case "lan_cred":
		var c oldCred
		return wirecodec.UnmarshalStrict(b, &c) == nil && c.V == 1 && c.HolderPub.ok()
	}
	return false
}

func TestOldVerifierRefusesNewObjects(t *testing.T) {
	v := buildIdentityV2()
	for _, c := range v.Cases {
		if c.Expect != "ok" {
			continue
		}
		switch c.Kind {
		case "grant":
			if p, _ := grant.PeekVersion(c.Grant.Grant); p == grant.Version { // control: an old verifier accepts v3
				if !oldAccepts("grant", c.Grant.Grant) {
					t.Fatal("previous rules refuse an unchanged v3 grant")
				}
				continue
			}
			if oldAccepts("grant", c.Grant.Grant) {
				t.Errorf("%s: read by a previous-version verifier", c.Name)
			}
			if p, _ := grant.PeekVersion(c.Grant.Grant); p != grant.VersionTagged {
				t.Errorf("%s: v %d", c.Name, p)
			}
		case "device_cert", "lan_cred":
			if oldAccepts(c.Kind, c.Object.Body) {
				t.Errorf("%s: read by a previous-version verifier", c.Name)
			}
		case "auth", "lan_auth":
			raw := c.Detail["auth_cbor"]
			if c.Kind == "lan_auth" {
				raw = c.Detail["lan_auth_cbor"]
			}
			var a oldAuth
			if err := wirecodec.Unmarshal(hexb(raw), &a); err != nil {
				t.Fatalf("%s: control messages decode leniently: %v", c.Name, err)
			}
			if c.Detail["sig_pq_alg"] != "" && len(a.MLDSA65) != 0 {
				t.Errorf("%s: a version 2 message carries an ML-DSA-65 signature", c.Name)
			}
		case "usage":
			var r map[string]json.RawMessage
			_ = json.Unmarshal([]byte(c.Detail["record_json"]), &r)
			var s map[string]json.RawMessage
			_ = json.Unmarshal(r["sig"], &s)
			if s["sig_mldsa65"] != nil || s["sig_pq"] == nil {
				t.Errorf("%s: old ingestors must see no sig_mldsa65", c.Name)
			}
		}
	}
}

// The version 1 Auth bytes of auth.json are reproduced by the current code.
func TestAuthV1VectorUnchanged(t *testing.T) {
	disk, err := os.ReadFile(filepath.Join("vectors", "auth.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Inputs map[string]string `json:"inputs"`
		Client map[string]any    `json:"client"`
		Device map[string]any    `json:"device"`
	}
	if err := json.Unmarshal(disk, &f); err != nil {
		t.Fatal(err)
	}
	in := f.Inputs
	for role, want := range map[identity.Role]map[string]any{identity.RoleClient: f.Client, identity.RoleDevice: f.Device} {
		k, err := identity.FromSeeds(hexb(in[string(role)+"_ed25519_seed"]), hexb(in[string(role)+"_mldsa65_seed"]))
		if err != nil {
			t.Fatal(err)
		}
		ai := identity.AuthInput{Role: role, SID: in["sid"], Grant: hexb(in["grant_bytes"]), LocalSPKI: hexb(in["client_spki"]), PeerSPKI: hexb(in["device_spki"]), Exporter: hexb(in["exporter"])}
		if role == identity.RoleDevice {
			ai.LocalSPKI, ai.PeerSPKI = ai.PeerSPKI, ai.LocalSPKI
		}
		a, err := identity.BuildAuth(k, ai)
		if err != nil {
			t.Fatal(err)
		}
		var frame bytes.Buffer
		if err := session.WriteFrame(&frame, session.Msg{T: session.MsgAuth, Auth: &a}); err != nil {
			t.Fatal(err)
		}
		if h(frame.Bytes()) != want["auth_msg_hex"] {
			t.Errorf("%s: framed auth differs from auth.json", role)
		}
	}
}
