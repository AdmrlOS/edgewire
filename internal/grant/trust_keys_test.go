package grant_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/sigalg"
)

func seedKey(t *testing.T, b byte) identity.PublicKey {
	t.Helper()
	k, err := identity.FromSeeds(bytes.Repeat([]byte{b}, 32), bytes.Repeat([]byte{b + 1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k.Public()
}

func FuzzParseTrustConfig(f *testing.F) {
	k, _ := identity.FromSeeds(bytes.Repeat([]byte{0x21}, 32), bytes.Repeat([]byte{0x22}, 32))
	e := grant.NewTrustEntry(grant.ScopeStandard, k.Public())
	e.Role, e.Keys = grant.RoleRoot, []grant.TrustKey{{Alg: sigalg.SLHDSASHA2192s, Key: b64(48, 2)}}
	b, _ := json.Marshal([]grant.TrustEntry{e})
	f.Add(b)
	f.Add([]byte(`[{"keys":[{"alg":"ML-DSA-87","key":""}]}]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		cfg, err := grant.ParseTrustConfig(b)
		if err != nil {
			return
		}
		for _, r := range append(cfg.Roots, cfg.Legacy...) {
			if _, err := r.ExtraKeys(); err != nil || (len(r.Keys) > 0 && r.Role != grant.RoleRoot) {
				t.Fatalf("accepted entry with bad keys: %v", err)
			}
		}
	})
}

func b64(n int, fill byte) string {
	return base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{fill}, n))
}

// A root entry may carry keys (spec/trust.md section 5.3); everything else
// about the trust file is unchanged.
func TestTrustFileKeys(t *testing.T) {
	ml87 := grant.TrustKey{Alg: sigalg.MLDSA87, Key: b64(2592, 1)}
	slh := grant.TrustKey{Alg: sigalg.SLHDSASHA2192s, Key: b64(48, 2)}
	root := func(keys ...grant.TrustKey) grant.TrustEntry {
		e := grant.NewTrustEntry(grant.ScopeStandard, seedKey(t, 0x21))
		e.Role, e.Keys = grant.RoleRoot, keys
		return e
	}
	issuer := grant.NewTrustEntry(grant.ScopeStandard, seedKey(t, 0x31))
	file := func(es ...grant.TrustEntry) []byte { b, _ := json.Marshal(es); return b }

	cfg, err := grant.ParseTrustConfig(file(root(ml87, slh), issuer))
	if err != nil {
		t.Fatal(err)
	}
	extra, err := cfg.Roots[0].ExtraKeys()
	if err != nil || len(extra) != 2 || extra[0].Alg != sigalg.MLDSA87 || len(extra[0].Key) != 2592 || extra[1].Alg != sigalg.SLHDSASHA2192s || len(extra[1].Key) != 48 {
		t.Fatalf("extra keys %v %v", extra, err)
	}
	if !reflect.DeepEqual(cfg.Roots[0].Keys, []grant.TrustKey{ml87, slh}) || cfg.Legacy[0].Keys != nil {
		t.Fatalf("keys not carried: %+v", cfg)
	}
	// Without keys an entry encodes exactly as before (keys is omitted).
	if b, _ := json.Marshal(root()); bytes.Contains(b, []byte("keys")) {
		t.Fatalf("empty keys encoded: %s", b)
	}

	otherRoot := grant.NewTrustEntry(grant.ScopeStandard, seedKey(t, 0x41))
	otherRoot.Role, otherRoot.Keys = grant.RoleRoot, []grant.TrustKey{slh}
	issuerWithKeys := issuer
	issuerWithKeys.Keys = []grant.TrustKey{ml87}
	explicitIssuer := issuerWithKeys
	explicitIssuer.Role = grant.RoleIssuer
	for name, b := range map[string][]byte{
		"keys on an absent-role entry": file(root(), issuerWithKeys),
		"keys on an issuer entry":      file(root(), explicitIssuer),
		"empty keys":                   bytes.Replace(file(root(ml87)), []byte(`"keys":[{`+`"alg":"ML-DSA-87","key":"`+ml87.Key+`"}]`), []byte(`"keys":[]`), 1),
		"unknown alg":                  file(root(grant.TrustKey{Alg: "RSA", Key: b64(48, 3)})),
		"Ed25519 in keys":              file(root(grant.TrustKey{Alg: sigalg.Ed25519, Key: b64(32, 3)})),
		"ML-DSA-65 in keys":            file(root(grant.TrustKey{Alg: sigalg.MLDSA65, Key: b64(1952, 3)})),
		"wrong size":                   file(root(grant.TrustKey{Alg: sigalg.SLHDSASHA2192s, Key: b64(47, 3)})),
		"bad base64":                   file(root(grant.TrustKey{Alg: sigalg.SLHDSASHA2192s, Key: "!" + b64(48, 3)[1:]})),
		"same alg twice":               file(root(slh, grant.TrustKey{Alg: sigalg.SLHDSASHA2192s, Key: b64(48, 9)})),
		"one key under two roots":      file(root(slh), otherRoot),
		"unknown member in a key":      bytes.Replace(file(root(slh)), []byte(`"alg":`), []byte(`"x":1,"alg":`), 1),
	} {
		if _, err := grant.ParseTrustConfig(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The lenient legacy parser ignores keys, as it ignored any unknown member.
	if _, err := grant.ParseTrustJSON(file(issuerWithKeys)); err != nil {
		t.Fatalf("legacy parser: %v", err)
	}
}
