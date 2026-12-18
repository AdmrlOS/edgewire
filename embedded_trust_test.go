package edgewire

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

// Approved production standard trust (spec/trust.md 8.2): two standard roots
// and the legacy standard issuer entry, retired at legacyRetire. The legacy
// key is the one the CLI ships and prod GET /v1/edgewire/trust returns.
const (
	liveStandardKID    = "caf357dec4f8ad36"
	liveStandardSHA256 = "6992fea6a87e4077ab76ea37ef03fa0911bf99dee31f1ab799ac9cf67ab9c56a"
	legacyRetire       = 1825027200 // 2027-11-01T00:00:00Z
)

var liveRootKIDs = []string{"b93a33be883fc07c", "f0e4a8dfc487ede5"}

func withEmbedded(t *testing.T, b []byte) {
	t.Helper()
	old := embeddedTrust
	embeddedTrust = b
	t.Cleanup(func() { embeddedTrust = old })
}

func clearTrustEnv(t *testing.T) {
	t.Helper()
	if v, ok := os.LookupEnv("ADMRL_EDGEWIRE_TRUST"); ok {
		os.Unsetenv("ADMRL_EDGEWIRE_TRUST")
		t.Cleanup(func() { os.Setenv("ADMRL_EDGEWIRE_TRUST", v) })
	}
}

func TestEmbeddedTrustIsApprovedStandardPublicRoot(t *testing.T) {
	sum := sha256.Sum256(embeddedTrust)
	if hex.EncodeToString(sum[:]) != liveStandardSHA256 {
		t.Fatalf("embedded trust sha256 %x differs from approved artifact", sum)
	}
	cfg, err := grant.ParseTrustConfig(embeddedTrust)
	if err != nil {
		t.Fatal(err)
	}
	if !embeddedConfigOK(cfg) || len(cfg.Roots) != 2 || len(cfg.Legacy) != 1 {
		t.Fatalf("want 2 standard roots and 1 bounded legacy entry, got %d/%d", len(cfg.Roots), len(cfg.Legacy))
	}
	for n, r := range cfg.Roots {
		if r.KID != liveRootKIDs[n] || r.Scope != grant.ScopeStandard || r.Role != grant.RoleRoot {
			t.Fatalf("root %d: kid=%s scope=%s role=%s", n, r.KID, r.Scope, r.Role)
		}
	}
	l := cfg.Legacy[0]
	if l.KID != liveStandardKID || l.Scope != grant.ScopeStandard || l.NotAfter != legacyRetire {
		t.Fatalf("legacy kid=%s scope=%s not_after=%d", l.KID, l.Scope, l.NotAfter)
	}
	var raw []map[string]any
	if err := json.Unmarshal(embeddedTrust, &raw); err != nil {
		t.Fatal(err)
	}
	for _, e := range raw { // public fields only
		for k := range e {
			switch k {
			case "kid", "scope", "ed25519", "mldsa65", "role", "not_after":
			default:
				t.Fatalf("unexpected field %q in embedded trust", k)
			}
		}
	}
	for _, e := range append(cfg.Roots, l) {
		pub, err := identity.ParseB64(e.Ed25519, e.MLDSA65)
		if err != nil {
			t.Fatal(err)
		}
		if len(pub.Ed25519) != 32 || len(pub.MLDSA65) != 1952 || grant.KID(pub) != e.KID {
			t.Fatalf("key sizes %d/%d or kid %s wrong", len(pub.Ed25519), len(pub.MLDSA65), grant.KID(pub))
		}
	}
}

func TestDefaultClientUsesEmbeddedAndRejectsOtherIssuers(t *testing.T) {
	clearTrustEnv(t)
	ts, err := NewClient(ClientOptions{}).trust()
	if err != nil {
		t.Fatalf("default embedded trust: %v", err)
	}
	// Test fixture issuer keys do not correspond to the live root.
	env := testkit.NewEnv([]string{"web"}, nil)
	if _, err := ts.Verify(env.Signed); !errors.Is(err, grant.ErrUnknown) {
		t.Fatalf("fixture-issuer grant accepted/other error: %v", err)
	}
	// The live kid cannot be reused with a forged key.
	forged := env.Signed
	forged.KID = liveStandardKID
	if _, err := ts.Verify(forged); err == nil {
		t.Fatal("grant with live kid but foreign signature accepted")
	}
}

func TestEmbeddedTrustRejectsRescueRootsAndCorruption(t *testing.T) {
	clearTrustEnv(t)
	rescue, _ := identity.Generate()
	rb, _ := json.Marshal([]grant.TrustEntry{grant.NewTrustEntry("rescue", rescue.Public())})
	for name, b := range map[string][]byte{
		"empty-array": []byte(`[]`), "empty": {}, "nil": nil, "garbage": []byte(`{`),
		"rescue-only": rb, "truncated": embeddedTrust[:len(embeddedTrust)/2],
	} {
		t.Run(name, func(t *testing.T) {
			withEmbedded(t, b)
			if _, err := NewClient(ClientOptions{}).trust(); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("want fail closed, got %v", err)
			}
		})
	}
	t.Run("standard-plus-rescue", func(t *testing.T) {
		var es []grant.TrustEntry
		json.Unmarshal(embeddedTrust, &es)
		es = append(es, grant.NewTrustEntry("rescue", rescue.Public()))
		mixed, _ := json.Marshal(es)
		withEmbedded(t, mixed)
		if _, err := NewClient(ClientOptions{}).trust(); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("rescue root in customer embed accepted: %v", err)
		}
	})
}

func TestExplicitEmptyTrustNeverFallsBackToEmbedded(t *testing.T) {
	clearTrustEnv(t)
	for _, b := range [][]byte{{}, []byte(`[]`), []byte(" \n")} {
		if _, err := NewClient(ClientOptions{TrustJSON: b}).trust(); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("TrustJSON %q fell back: %v", b, err)
		}
	}
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.json")
	os.WriteFile(empty, nil, 0o600)
	arr := filepath.Join(dir, "arr.json")
	os.WriteFile(arr, []byte(`[]`), 0o600)
	for name, v := range map[string]string{"empty-file": empty, "empty-array-file": arr, "missing": filepath.Join(dir, "none")} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("ADMRL_EDGEWIRE_TRUST", v)
			if _, err := NewClient(ClientOptions{}).trust(); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("env %s fell back: %v", name, err)
			}
		})
	}
	t.Run("env-set-but-empty-value", func(t *testing.T) {
		t.Setenv("ADMRL_EDGEWIRE_TRUST", "")
		if _, err := NewClient(ClientOptions{}).trust(); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("empty env value fell back to embedded: %v", err)
		}
	})
}

func TestExplicitOverridesStillWork(t *testing.T) {
	clearTrustEnv(t)
	env := testkit.NewEnv([]string{"web"}, nil)
	ts, err := NewClient(ClientOptions{TrustJSON: env.TrustJSON()}).trust()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Verify(env.Signed); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "t.json")
	os.WriteFile(f, env.TrustJSON(), 0o600)
	t.Setenv("ADMRL_EDGEWIRE_TRUST", f)
	ts, err = NewClient(ClientOptions{}).trust()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Verify(env.Signed); err != nil {
		t.Fatal(err)
	}
}
