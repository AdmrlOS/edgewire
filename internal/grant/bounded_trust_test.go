package grant_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

func TestBoundedEntryWindowAndGrantExp(t *testing.T) {
	env := testkit.NewEnv([]string{"web"}, nil)
	now := time.Now()
	ts := grant.NewTrustStore()
	ts.Now = func() time.Time { return now }
	pub := env.Issuer.Key.Public()
	if err := ts.AddBounded(env.Issuer.KID, grant.ScopeStandard, pub, now.Unix()-60, env.Grant.EXP, true); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Verify(env.Signed); err != nil {
		t.Fatalf("grant exp == not_after: %v", err)
	}
	// Merge keeps the latest not_after; a narrower certificate does not shrink it.
	if err := ts.AddBounded(env.Issuer.KID, grant.ScopeStandard, pub, now.Unix(), env.Grant.EXP-100, true); err != nil {
		t.Fatal(err)
	}
	if e := ts.Entries()[env.Issuer.KID]; e.NotAfter != env.Grant.EXP || e.NotBefore != now.Unix()-60 || !e.Certified {
		t.Fatalf("merge: %+v", e)
	}
	// A grant past the entry's not_after is rejected after signatures verify.
	short := grant.NewTrustStore()
	short.AddBounded(env.Issuer.KID, grant.ScopeStandard, pub, 0, env.Grant.EXP-1, true)
	if _, err := short.Verify(env.Signed); !errors.Is(err, grant.ErrInvalid) || !strings.Contains(err.Error(), "not_after") {
		t.Fatalf("grant beyond not_after: %v", err)
	}
	// Window with 30 s skew.
	for name, tc := range map[string]struct {
		nbf, naf int64
		ok       bool
	}{
		"nbf in 30s":  {now.Unix() + 30, env.Grant.EXP + 10, true},
		"nbf in 31s":  {now.Unix() + 31, env.Grant.EXP + 10, false},
		"naf -29s":    {0, now.Unix() - 29, false}, // usable, but grant exp is past it
		"naf -30s":    {0, now.Unix() - 30, false},
		"unbounded":   {0, 0, true},
		"nbf only ok": {now.Unix() - 1, 0, true},
	} {
		s := grant.NewTrustStore()
		s.Now = func() time.Time { return now }
		if err := s.AddBounded(env.Issuer.KID, grant.ScopeStandard, pub, tc.nbf, tc.naf, true); err != nil {
			t.Fatal(name, err)
		}
		_, err := s.Verify(env.Signed)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
		if name == "naf -30s" && !errors.Is(err, grant.ErrUnknown) {
			t.Errorf("%s: want unknown (outside window), got %v", name, err)
		}
	}
	other, _ := identity.Generate()
	if err := ts.AddBounded(env.Issuer.KID, grant.ScopeStandard, other.Public(), 0, 0, false); err == nil {
		t.Fatal("different key under same kid accepted")
	}
	if err := ts.AddBounded(env.Issuer.KID, "rescue", pub, 0, 0, false); err == nil {
		t.Fatal("same key under a second scope accepted")
	}
}

func TestParseTrustConfig(t *testing.T) {
	k := func() identity.PublicKey { x, _ := identity.Generate(); return x.Public() }
	r1, r2, r3, iss := k(), k(), k(), k()
	e := func(scope, role string, p identity.PublicKey, naf int64) map[string]any {
		te := grant.NewTrustEntry(scope, p)
		m := map[string]any{"kid": te.KID, "scope": scope, "ed25519": te.Ed25519, "mldsa65": te.MLDSA65}
		if role != "" {
			m["role"] = role
		}
		if naf != 0 {
			m["not_after"] = naf
		}
		return m
	}
	enc := func(es ...map[string]any) []byte { b, _ := json.Marshal(es); return b }
	cfg, err := grant.ParseTrustConfig(enc(e("standard", "root", r1, 0), e("standard", "issuer", iss, 1900000000), e("rescue", "", r2, 0)))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Roots) != 1 || len(cfg.Legacy) != 2 || cfg.Legacy[1].Role != grant.RoleIssuer || cfg.Legacy[0].NotAfter != 1900000000 {
		t.Fatalf("%+v", cfg)
	}
	if _, err := grant.ParseTrustConfig(enc(e("standard", "root", r1, 0))); err != nil {
		t.Fatalf("root-only file: %v", err)
	}
	dupHalf := e("standard", "", iss, 0)
	other := grant.NewTrustEntry("standard", r3)
	dupHalf["mldsa65"] = other.MLDSA65
	dupHalf["kid"] = grant.KID(identity.PublicKey{Ed25519: iss.Ed25519, MLDSA65: r3.MLDSA65})
	extra := e("standard", "", iss, 0)
	extra["future"] = true
	for name, b := range map[string][]byte{
		"empty":        []byte(`[]`),
		"3 roots":      enc(e("standard", "root", r1, 0), e("standard", "root", r2, 0), e("standard", "root", r3, 0)),
		"kid twice":    enc(e("standard", "root", r1, 0), e("standard", "", r1, 0)),
		"two scopes":   enc(e("standard", "", r1, 0), e("rescue", "", r1, 0)),
		"shared half":  enc(e("standard", "", r3, 0), dupHalf),
		"unknown role": enc(e("standard", "admin", r1, 0)),
		"empty role":   enc(e("standard", "", r1, 0), map[string]any{"kid": "x", "scope": "standard", "role": "", "ed25519": "", "mldsa65": ""}),
		"unknown key":  enc(extra),
		"bad scope":    enc(e("Standard", "", r1, 0)),
		"neg naf":      enc(e("standard", "", r1, -1)),
		"trailing":     append(enc(e("standard", "", r1, 0)), []byte(` []`)...),
	} {
		if _, err := grant.ParseTrustConfig(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// 2 roots per scope in both scopes is fine.
	if _, err := grant.ParseTrustConfig(enc(e("standard", "root", r1, 0), e("standard", "root", r2, 0), e("rescue", "root", r3, 0), e("rescue", "root", iss, 0))); err != nil {
		t.Fatal(err)
	}
	// ParseTrustJSON refuses roots but keeps legacy bounds.
	if _, err := grant.ParseTrustJSON(enc(e("standard", "root", r1, 0))); err == nil {
		t.Fatal("ParseTrustJSON accepted a root")
	}
	ts, err := grant.ParseTrustJSON(enc(e("standard", "issuer", iss, 1900000000)))
	if err != nil || ts.Entries()[grant.KID(iss)].NotAfter != 1900000000 {
		t.Fatalf("legacy bound: %v", err)
	}
}
