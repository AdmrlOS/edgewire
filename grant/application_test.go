package grant_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
)

// rawSigned models an old issuer or a malicious issuer bypassing Sign validation.
func rawSigned(t *testing.T, i *grant.Issuer, g *grant.Grant) grant.SignedGrant {
	t.Helper()
	raw, err := grant.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := i.Key.Sign(append([]byte(grant.Domain), raw...))
	if err != nil {
		t.Fatal(err)
	}
	return grant.SignedGrant{KID: i.KID, Grant: raw, SigEd: sig.Ed25519, SigMLDSA: sig.MLDSA65}
}

func TestApplicationBindingMatrix(t *testing.T) {
	e := base()
	rescue, _ := identity.Generate()
	ri := grant.NewIssuer(rescue)
	if err := e.Trust.Add(ri.KID, grant.ScopeRescue, rescue.Public()); err != nil {
		t.Fatal(err)
	}
	rows := []struct{ app, scope, prefix, target string }{
		{grant.ApplicationWorkloadForward, grant.ScopeStandard, "ew", "http"},
		{grant.ApplicationAdminSSH, grant.ScopeRescue, "ssh", "ssh"},
		{grant.ApplicationWorkloadExec, grant.ScopeRescue, "wx", "exec"},
		{grant.ApplicationAdminDebug, grant.ScopeRescue, "wd", "debug"},
	}
	for _, row := range rows {
		t.Run(row.app, func(t *testing.T) {
			g := *e.Grant
			g.Application, g.Scope, g.SID, g.Targets = row.app, row.scope, row.prefix+"_0123456789abcdef0123", []string{row.target}
			iss := e.Issuer
			if row.scope == grant.ScopeRescue {
				iss = ri
				g.Preset = grant.PresetRescue
			}
			sg, err := iss.Sign(&g)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.Trust.Verify(sg); err != nil {
				t.Fatal(err)
			}
			for name, mut := range map[string]func(*grant.Grant){
				"missing": func(g *grant.Grant) { g.Application = "" },
				"unknown": func(g *grant.Grant) { g.Application = "future-app" },
				"case":    func(g *grant.Grant) { g.Application = strings.ToUpper(g.Application) },
				"scope": func(g *grant.Grant) {
					if g.Scope == grant.ScopeStandard {
						g.Scope = grant.ScopeRescue
						g.Preset = grant.PresetRescue
					} else {
						g.Scope = grant.ScopeStandard
						g.Preset = grant.PresetDefault
					}
				},
				"prefix": func(g *grant.Grant) {
					g.SID = "wd_0123456789abcdef0123"
					if row.prefix == "wd" {
						g.SID = "ew_0123456789abcdef0123"
					}
				},
				"target": func(g *grant.Grant) {
					g.Targets = []string{"ssh"}
					if row.target == "ssh" {
						g.Targets = []string{"http"}
					}
				},
				"mixed-targets": func(g *grant.Grant) { g.Targets = []string{row.target, "debug"} },
			} {
				t.Run(name, func(t *testing.T) {
					bad := g
					mut(&bad)
					if _, err := iss.Sign(&bad); !errors.Is(err, grant.ErrInvalid) {
						t.Fatalf("Sign: %v", err)
					}
					if _, err := e.Trust.Verify(rawSigned(t, iss, &bad)); !errors.Is(err, grant.ErrInvalid) {
						t.Fatalf("validly signed bad content: %v", err)
					}
				})
			}
			// Tamper into another fully consistent application: signatures must still fail.
			tampered := g
			if row.app == grant.ApplicationAdminDebug {
				tampered.Application, tampered.SID, tampered.Targets = grant.ApplicationAdminSSH, "ssh_0123456789abcdef0123", []string{"ssh"}
			} else {
				tampered.Application, tampered.Scope, tampered.Preset, tampered.SID, tampered.Targets = grant.ApplicationAdminDebug, grant.ScopeRescue, grant.PresetRescue, "wd_0123456789abcdef0123", []string{"debug"}
			}
			sg.Grant, _ = grant.Marshal(&tampered)
			if _, err := e.Trust.Verify(sg); !errors.Is(err, grant.ErrInvalid) {
				t.Fatalf("tampered application: %v", err)
			}
		})
	}
}

func TestLegacyRescueCompatibility(t *testing.T) {
	e := base()
	rk, _ := identity.Generate()
	ri := grant.NewIssuer(rk)
	if err := e.Trust.Add(ri.KID, grant.ScopeRescue, rk.Public()); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ app, prefix, target string }{
		{grant.ApplicationAdminSSH, "ssh", "ssh"}, {grant.ApplicationWorkloadExec, "wx", "exec"}, {grant.ApplicationAdminDebug, "wd", "debug"},
	} {
		t.Run(row.app, func(t *testing.T) {
			g := *e.Grant
			g.V, g.Application, g.Scope, g.Preset, g.SID, g.Targets = 1, "", grant.ScopeRescue, grant.PresetRescue, row.prefix+"_0123456789abcdef0123", []string{row.target}
			sg := rawSigned(t, ri, &g)
			policy := grant.CompatibilityPolicy{LegacyRescueApplication: row.app}
			// Even an empty/null application key on v1 is not an old payload.
			for _, value := range []any{"", nil} {
				var fields map[string]any
				if err := grant.Unmarshal(sg.Grant, &fields); err != nil {
					t.Fatal(err)
				}
				fields["application"] = value
				raw, err := grant.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
				sig, err := ri.Key.Sign(append([]byte(grant.Domain), raw...))
				if err != nil {
					t.Fatal(err)
				}
				withKey := grant.SignedGrant{KID: ri.KID, Grant: raw, SigEd: sig.Ed25519, SigMLDSA: sig.MLDSA65}
				if _, err := e.Trust.VerifyWithPolicy(withKey, policy); !errors.Is(err, grant.ErrInvalid) {
					t.Fatalf("v1 application key %v: %v", value, err)
				}
			}
			if _, err := sg.Decode(); !errors.Is(err, grant.ErrInvalid) {
				t.Fatalf("default decode: %v", err)
			}
			if _, err := e.Trust.Verify(sg); !errors.Is(err, grant.ErrInvalid) {
				t.Fatalf("default verify: %v", err)
			}
			got, err := e.Trust.VerifyWithPolicy(sg, policy)
			if err != nil {
				t.Fatal(err)
			}
			if got.V != 1 || got.Application != "" {
				t.Fatal("legacy payload rewritten")
			}
			if err := got.CheckApplication(row.app, policy); err != nil {
				t.Fatal(err)
			}
			if err := got.CheckApplication(grant.ApplicationWorkloadForward, policy); !errors.Is(err, grant.ErrInvalid) {
				t.Fatalf("wrong handler: %v", err)
			}
			if _, err := e.Trust.VerifyWithPolicy(rawSigned(t, e.Issuer, &g), policy); !errors.Is(err, grant.ErrInvalid) {
				t.Fatalf("wrong issuer scope: %v", err)
			}
			for _, app := range []string{"", grant.ApplicationWorkloadForward, "unknown", grant.ApplicationAdminSSH, grant.ApplicationWorkloadExec, grant.ApplicationAdminDebug} {
				if app == row.app {
					continue
				}
				if _, err := e.Trust.VerifyWithPolicy(sg, grant.CompatibilityPolicy{LegacyRescueApplication: app}); !errors.Is(err, grant.ErrInvalid) {
					t.Fatalf("policy %q: %v", app, err)
				}
			}
			for name, mut := range map[string]func(*grant.Grant){
				"application-on-v1": func(g *grant.Grant) { g.Application = row.app },
				"standard":          func(g *grant.Grant) { g.Scope = grant.ScopeStandard; g.Preset = grant.PresetDefault },
				"mixed":             func(g *grant.Grant) { g.Targets = []string{row.target, "web"} },
				"wrong-target":      func(g *grant.Grant) { g.Targets = []string{"web"} },
				"wrong-prefix":      func(g *grant.Grant) { g.SID = "ew_0123456789abcdef0123" },
			} {
				t.Run(name, func(t *testing.T) {
					bad := g
					mut(&bad)
					if _, err := e.Trust.VerifyWithPolicy(rawSigned(t, ri, &bad), policy); !errors.Is(err, grant.ErrInvalid) {
						t.Fatal(err)
					}
				})
			}
			nu := g
			nu.EXP += 60
			if err := grant.CheckRenewal(&g, &nu); err != nil {
				t.Fatal(err)
			}
			nu.V, nu.Application = 2, row.app
			if err := grant.CheckRenewal(&g, &nu); !errors.Is(err, grant.ErrInvalid) {
				t.Fatalf("upgrade renewal: %v", err)
			}
			e.Trust.Now = func() time.Time { return time.Unix(g.EXP, 0).Add(time.Minute) }
			if _, err := e.Trust.VerifyWithPolicy(sg, policy); !errors.Is(err, grant.ErrExpired) {
				t.Fatalf("legacy expiry: %v", err)
			}
			e.Trust.Now = nil
		})
	}
	// No policy may enable customer v1.
	customer := *e.Grant
	customer.V, customer.Application = 1, ""
	for _, app := range []string{grant.ApplicationWorkloadForward, grant.ApplicationAdminSSH, grant.ApplicationWorkloadExec, grant.ApplicationAdminDebug} {
		if _, err := e.Trust.VerifyWithPolicy(rawSigned(t, e.Issuer, &customer), grant.CompatibilityPolicy{LegacyRescueApplication: app}); !errors.Is(err, grant.ErrInvalid) {
			t.Fatalf("customer v1 %q: %v", app, err)
		}
	}
}
