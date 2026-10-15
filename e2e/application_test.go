package e2e

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/client"
	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/server"
	"github.com/AdmrlOS/edgewire/signal"
)

func TestApplicationHandlerMismatchBeforeICE(t *testing.T) {
	env := testkit.NewEnv([]string{"http"}, nil)
	cs, ds := signal.NewMemPair()
	_, err := server.Accept(context.Background(), env.Signed, ds, nil, server.Options{
		Trust: env.Trust, Key: env.DeviceKey, Application: grant.ApplicationAdminSSH,
		Answer: func(signal.ICEInfo) error { t.Fatal("answered for wrong application"); return nil },
	})
	if !errors.Is(err, grant.ErrInvalid) {
		t.Fatalf("server: %v", err)
	}
	_, err = client.Dial(context.Background(), env.Signed, signal.ICEInfo{}, cs, client.Options{
		Trust: env.Trust, Key: env.ClientKey, Application: grant.ApplicationAdminSSH,
	})
	if !errors.Is(err, grant.ErrInvalid) {
		t.Fatalf("client: %v", err)
	}
}

// Exercise the real accept, dial and renewal path with an old absent-app payload.
// This models the staged verifier upgrade, not a production SSH process.
func TestLegacyRescueAcceptDialRenew(t *testing.T) {
	env := testkit.NewEnv([]string{"ssh"}, func(g *grant.Grant) {
		g.Application, g.Scope, g.Preset, g.SID = grant.ApplicationAdminSSH, grant.ScopeRescue, grant.PresetRescue, "ssh_0123456789abcdef0123"
	})
	if err := env.Trust.Add(env.Issuer.KID, grant.ScopeRescue, env.Issuer.Key.Public()); err != nil {
		t.Fatal(err)
	}
	env.Grant.V, env.Grant.Application = 1, ""
	sign := func(g *grant.Grant) grant.SignedGrant {
		raw, err := grant.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := env.Issuer.Key.Sign(append([]byte(grant.Domain), raw...))
		if err != nil {
			t.Fatal(err)
		}
		return grant.SignedGrant{KID: env.Issuer.KID, Grant: raw, SigEd: sig.Ed25519, SigMLDSA: sig.MLDSA65}
	}
	env.Signed = sign(env.Grant)
	policy := grant.CompatibilityPolicy{LegacyRescueApplication: grant.ApplicationAdminSSH}
	cs, ds := signal.NewMemPair()
	cli, dev := connect(t, env, nil, cs, ds,
		client.Options{Application: grant.ApplicationAdminSSH, Compatibility: policy},
		server.Options{Application: grant.ApplicationAdminSSH, Compatibility: policy})
	if cli.err != nil || dev.err != nil {
		t.Fatalf("client=%v device=%v", cli.err, dev.err)
	}
	nu := *env.Grant
	nu.EXP += 60
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := cli.s.RenewGrant(ctx, sign(&nu)); err != nil {
		t.Fatal(err)
	}
	if cli.s.Grant().EXP != nu.EXP || dev.s.Grant().EXP != nu.EXP {
		t.Fatal("renewal not installed")
	}
	nu.V, nu.Application = grant.VersionApplication, grant.ApplicationAdminSSH
	if err := cli.s.RenewGrant(ctx, sign(&nu)); !errors.Is(err, grant.ErrInvalid) {
		t.Fatalf("version-changing renewal: %v", err)
	}
}
