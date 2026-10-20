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

// Approved standard-only production issuer root (trust-provenance/PROVENANCE.md,
// authenticated prod GET /v1/edgewire/trust == owner-committed CLI c02a611).
const (
	liveStandardKID    = "caf357dec4f8ad36"
	liveStandardSHA256 = "1fbb63509e488a45654e05ddb026938c610459e52f990543a63b49e8c143c0b1"
)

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
	var raw []map[string]any
	if err := json.Unmarshal(embeddedTrust, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 1 {
		t.Fatalf("want exactly one standard root, got %d", len(raw))
	}
	for k := range raw[0] { // public fields only
		switch k {
		case "kid", "scope", "ed25519", "mldsa65":
		default:
			t.Fatalf("unexpected field %q in embedded trust", k)
		}
	}
	var es []grant.TrustEntry
	if err := json.Unmarshal(embeddedTrust, &es); err != nil {
		t.Fatal(err)
	}
	if es[0].KID != liveStandardKID || es[0].Scope != grant.ScopeStandard {
		t.Fatalf("got kid=%s scope=%s", es[0].KID, es[0].Scope)
	}
	pub, err := identity.ParseB64(es[0].Ed25519, es[0].MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	if len(pub.Ed25519) != 32 || len(pub.MLDSA65) != 1952 || grant.KID(pub) != liveStandardKID {
		t.Fatalf("key sizes %d/%d or kid %s wrong", len(pub.Ed25519), len(pub.MLDSA65), grant.KID(pub))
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
