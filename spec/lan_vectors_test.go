package spec_test

// spec/vectors/lan.json (spec/lan.md section 10): `go test ./spec -update`
// rewrites it from fixed seeds; `go test ./spec` checks it byte for byte and
// replays every verdict against the reference implementation.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/discovery"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/lanauth"
	"github.com/AdmrlOS/edgewire/internal/lancred"
	"github.com/AdmrlOS/edgewire/internal/session"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
	"github.com/AdmrlOS/edgewire/internal/wirecodec"
)

const (
	lanOrg    = "11111111-1111-4111-8111-111111111111"
	lanOrg2   = "44444444-4444-4444-8444-444444444444"
	lanDev    = "22222222-2222-4222-8222-222222222222"
	lanDev2   = "55555555-5555-4555-8555-555555555555"
	lanFleet  = "33333333-3333-4333-8333-333333333333"
	lanFleet2 = "66666666-6666-4666-8666-666666666666"
	lanCredID = "lc_00112233445566778899"
	// DomainBinding is the device-signed LAN binding domain (spec/lan.md 7.2).
	domainBinding = "admrl-edgewire-lan-binding"
)

type lanCase struct {
	Name    string                   `json:"name"`
	Kind    string                   `json:"kind"` // device_cert | lan_cred | grant | lan_auth | disc_name | lan_binding
	Now     int64                    `json:"now,omitempty"`
	Trust   json.RawMessage          `json:"trust,omitempty"` // overrides the file's trust
	Prior   []prior                  `json:"prior,omitempty"`
	Object  *trustchain.SignedObject `json:"object,omitempty"`
	IC      *trustchain.SignedObject `json:"ic,omitempty"`
	Cert    *trustchain.SignedObject `json:"device_cert,omitempty"` // lan_cred: the verifying device's certificate
	MinNBF  int64                    `json:"min_nbf,omitempty"`
	Revoked []string                 `json:"revoked,omitempty"`
	Grant   *grant.SignedGrant       `json:"signed_grant,omitempty"`
	Detail  map[string]string        `json:"detail,omitempty"`
	Expect  string                   `json:"expect"`
	Reason  string                   `json:"reason,omitempty"`
	Code    int                      `json:"code,omitempty"`
}

type lanVectors struct {
	Version  string                  `json:"version"`
	Note     string                  `json:"note"`
	Keys     map[string]seedKey      `json:"keys"`
	Trust    json.RawMessage         `json:"trust"`
	IssuerIC trustchain.SignedObject `json:"issuer_cert"`
	Domains  map[string]string       `json:"domains"`
	Cases    []lanCase               `json:"cases"`
}

type lanKeys struct {
	keys
	device, holder seedKey
}

func lanAllKeys() lanKeys {
	return lanKeys{keys: allKeys(), device: newSeed(0x31, 0x32), holder: newSeed(0x21, 0x22)}
}

func discKey() []byte { return bytes.Repeat([]byte{0x5a}, 16) }

func devCertBody(k lanKeys, mod func(*lancred.DeviceCert)) lancred.DeviceCert {
	c := lancred.DeviceCert{V: 1, Dev: lanDev, Org: lanOrg, Fleet: lanFleet, DevicePub: k.device.k.Public(), Disc: discKey(), LANPort: lancred.DefaultLANPort,
		Scope: grant.ScopeStandard, NBF: t0 - 60, EXP: t0 - 60 + lancred.MaxCertLifetime}
	if mod != nil {
		mod(&c)
	}
	return c
}

func credBody(k lanKeys, mod func(*lancred.Credential)) lancred.Credential {
	c := lancred.Credential{V: 1, ID: lanCredID, Application: grant.ApplicationWorkloadForward, Org: lanOrg, Principal: "service_account:sa1", Scope: grant.ScopeStandard,
		HolderPub: k.holder.k.Public(), Devs: []string{lanDev}, Fleets: []string{}, Targets: []string{"http", "metrics"}, Preset: grant.PresetDefault,
		Limits: lancred.Limits{Mbps: 100, Streams: 256, Sessions: 4}, NBF: t0 - 60, EXP: t0 - 60 + 604800}
	if mod != nil {
		mod(&c)
	}
	return c
}

func cborOf(v any) []byte {
	b, err := wirecodec.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// lanIC is trust.json's re-certification of the issuer (root2, 90 d).
func lanIC(k lanKeys) trustchain.SignedObject {
	return signedCert(k.root2, k.iss, "standard", 2, t0-60, t0+7776000-60)
}

func lanDetail(o trustchain.SignedObject, domain string) map[string]string {
	d := detail(o, domain)
	d["kid"] = o.KID
	return d
}

func mutate(body []byte, f func(map[string]any)) []byte {
	var m map[string]any
	if err := wirecodec.Unmarshal(body, &m); err != nil {
		panic(err)
	}
	f(m)
	return cborOf(m)
}

func dupKey(body []byte) []byte {
	b := append([]byte{body[0] + 1}, body[1:]...)
	return append(b, 0x61, 'v', 0x01)
}

type lanBinding struct {
	V          uint64 `cbor:"v" json:"v"`
	SID        string `cbor:"sid" json:"sid"`
	Dev        string `cbor:"dev" json:"dev"`
	CredID     string `cbor:"cred_id" json:"cred_id"`
	CredSHA256 string `cbor:"cred_sha256" json:"cred_sha256"`
	CertSHA256 string `cbor:"cert_sha256" json:"cert_sha256"`
	StartedAt  int64  `cbor:"started_at" json:"started_at"`
}

func authInputs(k lanKeys, cred, cert []byte, sid string) (client, device lanauth.Input) {
	exp := make([]byte, 64)
	for i := range exp {
		exp[i] = byte(i)
	}
	cs, ds := bytes.Repeat([]byte{0x42}, 44), bytes.Repeat([]byte{0x41}, 44)
	client = lanauth.Input{Role: identity.RoleClient, SID: sid, CredBody: cred, SignerSPKI: cs, PeerSPKI: ds, Exporter: exp}
	device = lanauth.Input{Role: identity.RoleDevice, SID: sid, CredBody: cred, CertBody: cert, SignerSPKI: ds, PeerSPKI: cs, Exporter: exp}
	return
}

func lanSID() (string, []byte) {
	raw := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99}
	sid, err := lanauth.SID(func(string, []byte, int) ([]byte, error) { return raw, nil })
	if err != nil {
		panic(err)
	}
	return sid, raw
}

func buildLAN() lanVectors {
	k := lanAllKeys()
	ic := lanIC(k)
	iss, err := lancred.NewIssuer(k.iss.k, ic)
	if err != nil {
		panic(err)
	}
	must := func(o trustchain.SignedObject, err error) trustchain.SignedObject {
		if err != nil {
			panic(err)
		}
		return o
	}
	cert := must(iss.SignCert(devCertBody(k, nil)))
	credDev := must(iss.SignCred(credBody(k, nil)))
	credFleet := must(iss.SignCred(credBody(k, func(c *lancred.Credential) { c.Devs, c.Fleets = []string{}, []string{lanFleet} })))
	credBoth := must(iss.SignCred(credBody(k, func(c *lancred.Credential) {
		c.Devs, c.Fleets, c.Targets = []string{lanDev, lanDev2}, []string{lanFleet, lanFleet2}, []string{"a", "b", "c"}
	})))
	raw := func(signer seedKey, domain string, body []byte) *trustchain.SignedObject {
		o := signRaw(signer, domain, body)
		return &o
	}
	credB := credDev.Body
	sg := signedGrant(k.iss, k.iss2, t0-60, t0+600)

	// Rescue-scope issuer certificate (rescue root certifies iss2).
	rescueIC := signedCert(k.rescue, k.iss2, "rescue", 1, t0-60, t0+86400)
	shortIC := signedCert(k.root, k.iss, "standard", 3, t0-60, t0+86400)
	revokeIss := signedList(k.root, "standard", 2, t0-60, trustchain.Revoked{KID: k.iss.KID, Until: t0 + 7776000})
	legacyTrust, _ := json.Marshal([]grant.TrustEntry{entry("standard", "", k.iss, 0)})
	icByIssuer := signedCert(k.iss2, k.iss, "standard", 4, t0-60, t0+86400)

	big := credBody(k, nil)
	big.Principal = "service_account:" + strings.Repeat("x", 200)
	oversize := signRaw(k.iss, lancred.DomainCredential, append(cborOf(big), bytes.Repeat([]byte{0}, 32<<10)...))

	targets33 := make([]string, 33)
	for i := range targets33 {
		targets33[i] = "t" + strconv.Itoa(100+i)
	}

	sid, sidRaw := lanSID()
	ci, di := authInputs(k, credB, cert.Body, sid)
	cauth, _ := lanauth.Build(k.holder.k, ci, (*lanauth.Object)(&credDev), nil, lanauth.Object(ic))
	dauth, _ := lanauth.Build(k.device.k, di, nil, (*lanauth.Object)(&cert), lanauth.Object(ic))
	authDetail := func(in lanauth.Input, a lanauth.LANAuth, signer seedKey) map[string]string {
		msg, _ := in.Bytes()
		var fr bytes.Buffer
		_ = session.WriteFrame(&fr, session.Msg{T: session.MsgLANAuth, LANAuth: &a})
		return map[string]string{"role": string(in.Role), "signer": signer.KID, "sid_exporter_label": lanauth.SIDLabel, "sid_exporter": h(sidRaw), "sid": sid,
			"auth_exporter_label": lanauth.AuthLabel, "auth_exporter_context": h([]byte(sid)), "auth_exporter": h(in.Exporter),
			"signer_spki": h(in.SignerSPKI), "peer_spki": h(in.PeerSPKI), "cred_body_sha256": sum(in.CredBody), "cert_body_sha256": sum(in.CertBody),
			"signed_message": h(msg), "signed_message_sha256": sum(msg), "sig_ed25519": h(a.SigEd25519),
			"sig_mldsa65_len": strconv.Itoa(len(a.SigMLDSA65)), "sig_mldsa65_sha256": sum(a.SigMLDSA65),
			"framed_msg_sha256": sum(fr.Bytes()), "framed_msg_len": strconv.Itoa(fr.Len())}
	}
	// Auth signed under the customer edgewire-auth domain instead.
	wrongMsg, _ := ci.Bytes()
	wrongMsg = append([]byte(identity.AuthDomain), wrongMsg[len(lanauth.Domain):]...)
	wsig, _ := k.holder.k.Sign(wrongMsg)
	wrongAuth := cauth
	wrongAuth.SigEd25519, wrongAuth.SigMLDSA65 = wsig.Ed25519, wsig.MLDSA65

	bind := lanBinding{V: 1, SID: sid, Dev: lanDev, CredID: lanCredID, CredSHA256: sum(credB), CertSHA256: sum(cert.Body), StartedAt: t0}
	bindSig, _ := k.device.k.Sign(append([]byte(domainBinding), cborOf(bind)...))
	badBind := bind
	badBind.CertSHA256 = sum([]byte("other"))
	badSig, _ := k.device.k.Sign(append([]byte(domainBinding), cborOf(badBind)...))
	bindDetail := func(b lanBinding, s identity.Signature) map[string]string {
		j, _ := json.Marshal(map[string]any{"v": b.V, "sid": b.SID, "dev": b.Dev, "cred_id": b.CredID, "cred_sha256": b.CredSHA256, "cert_sha256": b.CertSHA256,
			"started_at": b.StartedAt, "cert": cert, "sig_ed25519": s.Ed25519, "sig_mldsa65": s.MLDSA65})
		return map[string]string{"binding_cbor": h(cborOf(b)), "signed_message_prefix": h([]byte(domainBinding)), "sig_ed25519": h(s.Ed25519),
			"sig_mldsa65_len": strconv.Itoa(len(s.MLDSA65)), "sig_mldsa65_sha256": sum(s.MLDSA65), "json": string(j)}
	}

	discDetail := map[string]string{"disc": h(discKey()), "dev": lanDev, "label": discovery.Label(discKey(), lanDev), "name": discovery.Name(discKey(), lanDev),
		"form_uuid": lanDev, "form_admrl": lanDev + ".admrl", "form_admrl_dot": lanDev + ".admrl.", "form_upper": strings.ToUpper(lanDev)}

	ptr := func(o trustchain.SignedObject) *trustchain.SignedObject { return &o }
	pic := ptr(ic)
	now := t0
	cases := []lanCase{
		{Name: "device certificate", Kind: "device_cert", Now: now, Object: ptr(cert), IC: pic, Detail: lanDetail(cert, lancred.DomainDeviceCert), Expect: "ok"},
		{Name: "credential, device scope", Kind: "lan_cred", Now: now, Object: ptr(credDev), IC: pic, Cert: ptr(cert), Detail: lanDetail(credDev, lancred.DomainCredential), Expect: "ok"},
		{Name: "credential, fleet scope", Kind: "lan_cred", Now: now, Object: ptr(credFleet), IC: pic, Cert: ptr(cert), Detail: lanDetail(credFleet, lancred.DomainCredential), Expect: "ok"},
		{Name: "credential, devices and fleets, sorted", Kind: "lan_cred", Now: now, Object: ptr(credBoth), IC: pic, Cert: ptr(cert), Detail: lanDetail(credBoth, lancred.DomainCredential), Expect: "ok"},
		{Name: "credential verified through an installed certificate", Kind: "lan_cred", Now: now, Prior: []prior{{"cert", ic}}, Object: ptr(credDev), Cert: ptr(cert), Expect: "ok"},
		{Name: "lan_auth client", Kind: "lan_auth", Detail: authDetail(ci, cauth, k.holder), Expect: "ok"},
		{Name: "lan_auth device", Kind: "lan_auth", Detail: authDetail(di, dauth, k.device), Expect: "ok"},
		{Name: "discovery name", Kind: "disc_name", Detail: discDetail, Expect: "ok"},
		{Name: "lan binding", Kind: "lan_binding", Cert: ptr(cert), Detail: bindDetail(bind, bindSig), Expect: "ok"},

		{Name: "credential signed under edgewire-grant", Kind: "lan_cred", Now: now, Object: raw(k.iss, grant.Domain, credB), IC: pic, Cert: ptr(cert), Expect: "reject", Reason: "signature", Code: 1},
		{Name: "grant v3 presented as a LAN credential", Kind: "lan_cred", Now: now, Object: &trustchain.SignedObject{KID: sg.KID, Body: sg.Grant, SigEd25519: sg.SigEd, SigMLDSA65: sg.SigMLDSA}, IC: pic, Cert: ptr(cert), Expect: "reject", Reason: "malformed", Code: 1},
		{Name: "LAN credential presented to the edgewire grant verifier", Kind: "grant", Now: now, Prior: []prior{{"cert", ic}}, Grant: &grant.SignedGrant{KID: credDev.KID, Grant: credB, SigEd: credDev.SigEd25519, SigMLDSA: credDev.SigMLDSA65}, Expect: "reject", Reason: "grant_invalid"},
		{Name: "device certificate signed by a rescue-scope key", Kind: "device_cert", Now: now, Object: raw(k.iss2, lancred.DomainDeviceCert, cert.Body), IC: &rescueIC, Expect: "reject", Reason: "untrusted"},
		{Name: "credential exp - nbf = 2592001", Kind: "lan_cred", Now: now, Object: raw(k.iss, lancred.DomainCredential, cborOf(credBody(k, func(c *lancred.Credential) { c.EXP = c.NBF + 2592001 }))), IC: pic, Cert: ptr(cert), Expect: "reject", Reason: "bounds", Code: 1},
		{Name: "credential expired by 31 s", Kind: "lan_cred", Now: t0 - 60 + 604800 + 31, Object: ptr(credDev), IC: pic, Cert: ptr(cert), Expect: "reject", Reason: "expired", Code: 2},
		{Name: "credential nbf below min_nbf", Kind: "lan_cred", Now: now, MinNBF: t0, Object: ptr(credDev), IC: pic, Cert: ptr(cert), Expect: "reject", Reason: "revoked", Code: 3},
		{Name: "revoked credential id", Kind: "lan_cred", Now: now, Revoked: []string{lanCredID}, Object: ptr(credDev), IC: pic, Cert: ptr(cert), Expect: "reject", Reason: "revoked", Code: 3},
		{Name: "device not in devs and fleet not in fleets", Kind: "lan_cred", Now: now, Object: ptr(credDev), IC: pic,
			Cert: ptr(must(iss.SignCert(devCertBody(k, func(c *lancred.DeviceCert) { c.Dev, c.Fleet = lanDev2, lanFleet2 })))), Expect: "reject", Reason: "scope", Code: 1},
		{Name: "credential org differs from the certificate org", Kind: "lan_cred", Now: now, Object: ptr(credDev), IC: pic,
			Cert: ptr(must(iss.SignCert(devCertBody(k, func(c *lancred.DeviceCert) { c.Org = lanOrg2 })))), Expect: "reject", Reason: "scope", Code: 1},
		{Name: "unknown body key", Kind: "lan_cred", Now: now, Object: raw(k.iss, lancred.DomainCredential, mutate(credB, func(m map[string]any) { m["extra"] = uint64(1) })), IC: pic, Cert: ptr(cert), Expect: "reject", Reason: "malformed", Code: 1},
		{Name: "duplicate body key", Kind: "lan_cred", Now: now, Object: raw(k.iss, lancred.DomainCredential, dupKey(credB)), IC: pic, Cert: ptr(cert), Expect: "reject", Reason: "malformed", Code: 1},
		{Name: "33 targets", Kind: "lan_cred", Now: now, Object: raw(k.iss, lancred.DomainCredential, cborOf(credBody(k, func(c *lancred.Credential) { c.Targets = targets33 }))), IC: pic, Cert: ptr(cert), Expect: "reject", Reason: "bounds", Code: 1},
		{Name: "reserved target ssh", Kind: "lan_cred", Now: now, Object: raw(k.iss, lancred.DomainCredential, cborOf(credBody(k, func(c *lancred.Credential) { c.Targets = []string{"http", "ssh"} }))), IC: pic, Cert: ptr(cert), Expect: "reject", Reason: "bounds", Code: 1},
		{Name: "envelope over 32 KiB", Kind: "lan_cred", Now: now, Object: &oversize, IC: pic, Cert: ptr(cert), Expect: "reject", Reason: "malformed", Code: 1},
		{Name: "lan_auth signed under edgewire-auth", Kind: "lan_auth", Detail: authDetail(ci, wrongAuth, k.holder), Expect: "reject", Reason: "signature"},
		{Name: "binding with wrong cert_sha256", Kind: "lan_binding", Cert: ptr(cert), Detail: bindDetail(badBind, badSig), Expect: "reject", Reason: "binding"},
		{Name: "credential signed by a legacy (uncertified) issuer entry", Kind: "lan_cred", Now: now, Trust: legacyTrust, Object: ptr(credDev), Cert: ptr(cert), Expect: "reject", Reason: "untrusted", Code: 1},
		{Name: "credential exp one second past its issuer certificate exp", Kind: "lan_cred", Now: now,
			Object: raw(k.iss, lancred.DomainCredential, cborOf(credBody(k, func(c *lancred.Credential) { c.EXP = t0 + 86400 + 1 }))), IC: &shortIC, Cert: ptr(cert), Expect: "reject", Reason: "bounds", Code: 1},
		{Name: "credential exp at its issuer certificate exp", Kind: "lan_cred", Now: now,
			Object: raw(k.iss, lancred.DomainCredential, cborOf(credBody(k, func(c *lancred.Credential) { c.EXP = t0 + 86400 }))), IC: &shortIC, Cert: ptr(cert), Expect: "ok"},
		{Name: "device certificate whose issuer kid is revoked", Kind: "device_cert", Now: now, Prior: []prior{{"list", revokeIss}}, Object: ptr(cert), IC: pic, Expect: "reject", Reason: "revoked"},
		{Name: "carried ic signed by an issuer key", Kind: "lan_cred", Now: now, Object: ptr(credDev), IC: &icByIssuer, Cert: ptr(cert), Expect: "reject", Reason: "untrusted", Code: 1},
		{Name: "device certificate exp - nbf = 2678401", Kind: "device_cert", Now: now, Object: raw(k.iss, lancred.DomainDeviceCert, cborOf(devCertBody(k, func(c *lancred.DeviceCert) { c.EXP = c.NBF + 2678401 }))), IC: pic, Expect: "reject", Reason: "bounds"},
		{Name: "device certificate lan_port 0", Kind: "device_cert", Now: now, Object: raw(k.iss, lancred.DomainDeviceCert, cborOf(devCertBody(k, func(c *lancred.DeviceCert) { c.LANPort = 0 }))), IC: pic, Expect: "reject", Reason: "bounds"},
	}
	return lanVectors{Version: "lan-1", Trust: chainTrust(k.keys), IssuerIC: ic, Cases: cases,
		Note: "signed bytes = domain || body; lan_auth message = domain || role || sid || SHA256(cred body) || SHA256(cert body or empty) || SHA256(signer SPKI) || SHA256(peer SPKI) || auth exporter; exporters are fixed inputs (a real session derives them from TLS); SPKI values are opaque DER stand-ins",
		Keys: map[string]seedKey{"root": k.root, "root2": k.root2, "rescue_root": k.rescue, "issuer": k.iss, "issuer2": k.iss2, "device": k.device, "holder": k.holder},
		Domains: map[string]string{"device_cert": h([]byte(lancred.DomainDeviceCert)), "lan_cred": h([]byte(lancred.DomainCredential)), "lan_auth": h([]byte(lanauth.Domain)),
			"lan_binding": h([]byte(domainBinding)), "disc_name": h([]byte(discovery.NameDomain))}}
}

var lanReasons = []struct {
	name string
	err  error
}{
	{"malformed", lancred.ErrMalformed}, {"untrusted", lancred.ErrUntrusted}, {"signature", lancred.ErrSignature}, {"bounds", lancred.ErrBounds},
	{"not_yet_valid", lancred.ErrNotYetValid}, {"expired", lancred.ErrExpired}, {"revoked", lancred.ErrRevoked}, {"scope", lancred.ErrScope},
	{"grant_invalid", grant.ErrInvalid}, {"grant_unknown", grant.ErrUnknown}, {"binding", errBinding}, {"signature", errAuthSig},
}

var (
	errBinding = errors.New("binding mismatch")
	errAuthSig = errors.New("lan_auth signature")
)

func lanReasonOf(err error) string {
	for _, r := range lanReasons {
		if errors.Is(err, r.err) {
			return r.name
		}
	}
	return "other: " + err.Error()
}

func hexb(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func lanVerdict(file lanVectors, c lanCase) (error, int) {
	keyOf := func(n string) *identity.Keypair {
		s := file.Keys[n]
		k, _ := identity.FromSeeds(hexb(s.Ed25519), hexb(s.MLDSA65))
		return k
	}
	switch c.Kind {
	case "disc_name":
		d := c.Detail
		if discovery.Label(hexb(d["disc"]), d["dev"]) != d["label"] || discovery.Name(hexb(d["disc"]), d["dev"]) != d["name"] {
			return errors.New("name mismatch"), 0
		}
		for _, f := range []string{"form_uuid", "form_admrl", "form_admrl_dot", "form_upper"} {
			if u, ok := discovery.ParseDeviceName(d[f]); !ok || u != d["dev"] {
				return errors.New("form " + f), 0
			}
		}
		return nil, 0
	case "lan_auth":
		// Rebuild the signed message from the spec layout, check the sid
		// derivation and the Ed25519 half (the file pins ML-DSA by digest).
		d := c.Detail
		raw := hexb(d["sid_exporter"])
		if sid, _ := lanauth.SID(func(string, []byte, int) ([]byte, error) { return raw, nil }); sid != d["sid"] {
			return errors.New("sid"), 0
		}
		hs, hp := sha256.Sum256(hexb(d["signer_spki"])), sha256.Sum256(hexb(d["peer_spki"]))
		lay := append([]byte(lanauth.Domain+d["role"]+d["sid"]), hexb(d["cred_body_sha256"])...)
		lay = append(append(append(append(lay, hexb(d["cert_body_sha256"])...), hs[:]...), hp[:]...), hexb(d["auth_exporter"])...)
		msg := hexb(d["signed_message"])
		if !bytes.Equal(lay, msg) || sum(msg) != d["signed_message_sha256"] {
			return errors.New("layout"), 0
		}
		signer := keyOf("holder")
		if d["role"] == string(identity.RoleDevice) {
			signer = keyOf("device")
		}
		if !identity.VerifyEd25519(signer.Public().Ed25519, msg, hexb(d["sig_ed25519"])) {
			return errAuthSig, 0
		}
		return nil, 0
	case "lan_binding":
		var b lanBinding
		if err := json.Unmarshal([]byte(c.Detail["json"]), &b); err != nil {
			return err, 0
		}
		if b.CertSHA256 != sum(c.Cert.Body) {
			return errBinding, 0
		}
		if h(cborOf(b)) != c.Detail["binding_cbor"] {
			return errors.New("cbor"), 0
		}
		return nil, 0
	}
	trust := file.Trust
	if c.Trust != nil {
		trust = c.Trust
	}
	cfg, err := grant.ParseTrustConfig(trust)
	if err != nil {
		return err, 0
	}
	now := time.Unix(c.Now, 0)
	ch, err := trustchain.New(cfg, trustchain.Options{Scopes: []string{"standard"}, Now: func() time.Time { return now }})
	if err != nil {
		return err, 0
	}
	for _, p := range c.Prior {
		if p.Kind == "cert" {
			_, err = ch.InstallCert(p.Object, now)
		} else {
			err = ch.AcceptList(p.Object, now)
		}
		if err != nil {
			return errors.New("prior failed: " + err.Error()), 0
		}
	}
	switch c.Kind {
	case "device_cert":
		_, err := lancred.VerifyDeviceCert(ch, *c.Object, c.IC, now)
		return err, 0
	case "grant":
		_, err := ch.Store().Verify(*c.Grant)
		return err, 0
	case "lan_cred":
		cert, err := lancred.DecodeDeviceCert(c.Cert.Body)
		if err != nil {
			return err, 0
		}
		cred, _, err := lancred.VerifyCredential(ch, *c.Object, c.IC, now)
		if err == nil {
			revoked := map[string]bool{}
			for _, id := range c.Revoked {
				revoked[id] = true
			}
			err = cred.Admit(cert, c.MinNBF, func(id string) bool { return revoked[id] })
		}
		if err != nil {
			return err, int(lancred.Code(err))
		}
		return nil, 0
	}
	return errors.New("unknown kind " + c.Kind), 0
}

func TestLANVectors(t *testing.T) {
	v := buildLAN()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	path := filepath.Join("vectors", "lan.json")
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
		t.Fatal("vectors/lan.json differs from the generator (run go test ./spec -update only for an intended change)")
	}
	var file lanVectors
	if err := json.Unmarshal(disk, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) != len(v.Cases) {
		t.Fatal("case count")
	}
	for _, c := range file.Cases {
		err, code := lanVerdict(file, c)
		switch {
		case c.Expect == "ok" && err != nil:
			t.Errorf("%s: want ok, got %v", c.Name, err)
		case c.Expect == "reject" && err == nil:
			t.Errorf("%s: accepted", c.Name)
		case c.Expect == "reject" && lanReasonOf(err) != c.Reason:
			t.Errorf("%s: reason %s, want %s (%v)", c.Name, lanReasonOf(err), c.Reason, err)
		case c.Expect == "reject" && c.Code != 0 && code != c.Code:
			t.Errorf("%s: code %d, want %d", c.Name, code, c.Code)
		}
		if c.Detail != nil && c.Object != nil {
			if sum(c.Object.Body) != c.Detail["body_cbor_sha256"] || h(c.Object.Body) != c.Detail["body_cbor"] {
				t.Errorf("%s: detail does not match object", c.Name)
			}
		}
	}
}

// TestLANAuthVectorSignatures checks both signature halves of the lan_auth
// vectors with the full verifier.
func TestLANAuthVectorSignatures(t *testing.T) {
	k := lanAllKeys()
	v := buildLAN()
	sid, _ := lanSID()
	ci, di := authInputs(k, v.Cases[1].Object.Body, v.Cases[0].Object.Body, sid)
	for _, x := range []struct {
		in     lanauth.Input
		signer seedKey
	}{{ci, k.holder}, {di, k.device}} {
		a, err := lanauth.Build(x.signer.k, x.in, (*lanauth.Object)(v.Cases[1].Object), (*lanauth.Object)(v.Cases[0].Object), lanauth.Object(v.IssuerIC))
		if err != nil {
			t.Fatal(err)
		}
		view := x.in
		view.SignerSPKI, view.PeerSPKI = x.in.PeerSPKI, x.in.SignerSPKI
		if err := lanauth.Verify(a, x.in.Role, x.signer.k.Public(), view); err != nil {
			t.Errorf("%s: %v", x.in.Role, err)
		}
		if err := lanauth.Verify(a, x.in.Role, k.iss.k.Public(), view); err == nil {
			t.Errorf("%s: verified with another key", x.in.Role)
		}
	}
}
