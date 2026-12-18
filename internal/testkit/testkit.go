// Package testkit builds grants, keys and in-memory paths for tests and
// examples. It is not part of the public API.
package testkit

import (
	"encoding/json"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/sigalg"
)

const (
	Org = "11111111-1111-4111-8111-111111111111"
	Dev = "22222222-2222-4222-8222-222222222222"
)

// Env is a complete issuer + client + device setup.
type Env struct {
	Issuer    *grant.Issuer
	Trust     *grant.TrustStore
	ClientKey *identity.Keypair
	DeviceKey *identity.Keypair
	Signed    grant.SignedGrant
	Grant     *grant.Grant
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// NewEnv creates keys and a valid standard grant for targets; mod can alter
// the grant before signing.
func NewEnv(targets []string, mod func(*grant.Grant)) *Env {
	return NewEnvAlg(sigalg.MLDSA65, sigalg.MLDSA65, targets, mod)
}

// NewEnvAlg is NewEnv with client and device keys of the given post-quantum
// algorithms (the issuer stays ML-DSA-65).
func NewEnvAlg(clientAlg, deviceAlg string, targets []string, mod func(*grant.Grant)) *Env {
	e := &Env{ClientKey: must(identity.GenerateAlg(clientAlg)), DeviceKey: must(identity.GenerateAlg(deviceAlg))}
	e.Issuer = grant.NewIssuer(must(identity.Generate()))
	e.Trust = grant.NewTrustStore()
	if err := e.Trust.Add(e.Issuer.KID, grant.ScopeStandard, e.Issuer.Key.Public()); err != nil {
		panic(err)
	}
	e.Resign(targets, mod)
	return e
}

// TrustJSON is the issuer key in trust-file format (grant.ParseTrustJSON).
func (e *Env) TrustJSON() []byte {
	b, err := json.Marshal([]grant.TrustEntry{grant.NewTrustEntry(grant.ScopeStandard, e.Issuer.Key.Public())})
	if err != nil {
		panic(err)
	}
	return b
}

// Resign mints a fresh grant (new sid) with the env's keys.
func (e *Env) Resign(targets []string, mod func(*grant.Grant)) {
	now := time.Now()
	g := &grant.Grant{
		V: grant.Version, Rev: 1, Application: grant.ApplicationWorkloadForward, SID: must(grant.NewSID()), Org: Org, Dev: Dev, Principal: "user:alice", Scope: grant.ScopeStandard,
		ClientPub: e.ClientKey.Public(), DevicePub: e.DeviceKey.Public(), Targets: grant.SortTargets(targets),
		Paths: grant.Paths{}, ICEServers: []grant.ICEServer{}, Preset: grant.PresetDefault,
		Limits: grant.Limits{Streams: 256}, Liveness: grant.LivenessFast,
		NBF: now.Add(-time.Minute).Unix(), EXP: now.Add(14 * time.Minute).Unix(),
	}
	if mod != nil {
		mod(g)
	}
	e.Grant = g
	e.Signed = must(e.Issuer.Sign(g))
}
