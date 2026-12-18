package testkit

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/lancred"
	"github.com/AdmrlOS/edgewire/internal/sigalg"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
)

// Fleet is the fleet of the LAN test device.
const Fleet = "33333333-3333-4333-8333-333333333333"

// LANEnv is a root, a certified issuer, a device certificate and a holder
// credential for LAN tests (spec/lan.md).
type LANEnv struct {
	Root      *identity.Keypair
	TrustJSON []byte // trust file with the standard root only
	Issuer    *lancred.Issuer
	DeviceKey *identity.Keypair
	HolderKey *identity.Keypair
	Cert      lancred.Signed
	CertBody  *lancred.DeviceCert
	Cred      lancred.Signed
	CredBody  *lancred.Credential
	Disc      []byte
}

// NewLANEnv builds an environment valid around now. port is the certificate
// lan_port; targets the credential's targets.
func NewLANEnv(now time.Time, port int, targets ...string) *LANEnv {
	return NewLANEnvAlg(now, port, sigalg.MLDSA65, sigalg.MLDSA65, targets...)
}

// NewLANEnvAlg is NewLANEnv with device and holder keys of the given
// post-quantum algorithms (root and issuer stay ML-DSA-65).
func NewLANEnvAlg(now time.Time, port int, deviceAlg, holderAlg string, targets ...string) *LANEnv {
	e := &LANEnv{Root: must(identity.Generate()), DeviceKey: must(identity.GenerateAlg(deviceAlg)), HolderKey: must(identity.GenerateAlg(holderAlg)), Disc: bytes.Repeat([]byte{0x5a}, 16)}
	iss := must(identity.Generate())
	t := now.Unix()
	ic := must(trustchain.SignCert(e.Root, trustchain.IssuerCert{V: 1, KID: grant.KID(iss.Public()), Scope: grant.ScopeStandard, Pub: iss.Public(), Serial: 1, NBF: t - 3600, EXP: t + 40*86400}))
	e.Issuer = must(lancred.NewIssuer(iss, ic))
	e.TrustJSON = must(json.Marshal([]grant.TrustEntry{rootEntry(e.Root)}))
	cb := lancred.DeviceCert{V: 1, Dev: Dev, Org: Org, Fleet: Fleet, DevicePub: e.DeviceKey.Public(), Disc: e.Disc, LANPort: uint64(port), Scope: grant.ScopeStandard, NBF: t - 60, EXP: t + 8*86400} // #nosec G115 -- test port
	e.Cert = must(e.Issuer.SignCert(cb))
	e.CertBody = &cb
	if len(targets) == 0 {
		targets = []string{"web"}
	}
	cr := lancred.Credential{V: 1, ID: "lc_00112233445566778899", Application: grant.ApplicationWorkloadForward, Org: Org, Principal: "service_account:sa1", Scope: grant.ScopeStandard,
		HolderPub: e.HolderKey.Public(), Devs: []string{Dev}, Fleets: []string{}, Targets: grant.SortTargets(targets), Preset: grant.PresetDefault,
		Limits: lancred.Limits{Streams: 256, Sessions: 4}, NBF: t - 60, EXP: t + 7*86400}
	e.Cred = must(e.Issuer.SignCred(cr))
	e.CredBody = &cr
	if deviceAlg != sigalg.MLDSA65 { // the issuer chose version 2
		e.CertBody = must(lancred.DecodeDeviceCert(e.Cert.Body))
	}
	if holderAlg != sigalg.MLDSA65 {
		e.CredBody = must(lancred.DecodeCredential(e.Cred.Body))
	}
	return e
}

func rootEntry(k *identity.Keypair) grant.TrustEntry {
	en := grant.NewTrustEntry(grant.ScopeStandard, k.Public())
	en.Role = grant.RoleRoot
	return en
}

// Chain is a fresh customer chain from TrustJSON.
func (e *LANEnv) Chain() *trustchain.Chain {
	cfg := must(grant.ParseTrustConfig(e.TrustJSON))
	return must(trustchain.New(cfg, trustchain.Options{Scopes: []string{grant.ScopeStandard}}))
}
