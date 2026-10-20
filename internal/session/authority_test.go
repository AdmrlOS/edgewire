package session

import (
	"context"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"testing"
	"time"
)

func TestCustomerSessionRequiresVerifiedAuthority(t *testing.T) {
	env := testkit.NewEnv([]string{"echo"}, nil)
	bad := env.Signed
	bad.SigEd = append([]byte(nil), bad.SigEd...)
	bad.SigEd[0] ^= 1
	for name, p := range map[string]*grant.SessionPolicy{
		"missing-trust":     grant.NewSessionPolicy(nil, env.Signed, nil),
		"invalid-signature": grant.NewSessionPolicy(env.Trust, bad, nil),
	} {
		t.Run(name, func(t *testing.T) {
			cp, _ := testkit.MemPair(t)
			c, err := Dial(context.Background(), Config{Key: env.ClientKey, Policy: p, ALPN: ALPNStandard, Path: cp})
			if err == nil || c != nil {
				t.Fatal("constructed unauthenticated session")
			}
		})
	}
	cp, _ := testkit.MemPair(t)
	if c, err := Dial(context.Background(), Config{Key: env.ClientKey, ALPN: ALPNStandard, Path: cp}); err == nil || c != nil {
		t.Fatal("accepted absent authority")
	}
}

func TestCustomerAdapterRejectsSuccessorBoundaryChanges(t *testing.T) {
	env := testkit.NewEnv([]string{"echo"}, nil)
	for name, change := range map[string]func(*grant.Grant){
		"tenant":      func(g *grant.Grant) { g.Org = "11111111-1111-1111-1111-111111111111" },
		"device":      func(g *grant.Grant) { g.Dev = "11111111-1111-1111-1111-111111111111" },
		"principal":   func(g *grant.Grant) { g.Principal = "user:11111111-1111-1111-1111-111111111111" },
		"application": func(g *grant.Grant) { g.Application = "admin-ssh" },
		"scope":       func(g *grant.Grant) { g.Scope = "rescue" },
		"client-key":  func(g *grant.Grant) { g.ClientPub = env.DeviceKey.Public() },
		"device-key":  func(g *grant.Grant) { g.DevicePub = env.ClientKey.Public() },
		"replay":      func(g *grant.Grant) { g.Rev = 1 },
		"expired":     func(g *grant.Grant) { g.EXP = time.Now().Add(-time.Minute).Unix() },
		"future":      func(g *grant.Grant) { g.NBF = time.Now().Add(5 * time.Minute).Unix(); g.EXP = g.NBF + 60 },
	} {
		t.Run(name, func(t *testing.T) {
			p := grant.NewSessionPolicy(env.Trust, env.Signed, nil)
			g := *env.Grant
			g.Rev++
			change(&g)
			raw, err := grant.Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := env.Issuer.SignRaw(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = p.Check(signed, time.Now()); err == nil {
				t.Fatal("Check accepted boundary change")
			}
			if _, _, _, err = p.Accept(signed, time.Now()); err == nil {
				t.Fatal("Accept accepted boundary change")
			}
			if grant.CurrentGrant(p).Rev != 1 {
				t.Fatal("rejection advanced revision")
			}
		})
	}
}
