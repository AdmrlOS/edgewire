package edgewire

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

func TestReviewExplicitBeatsEnv(t *testing.T) {
	clearTrustEnv(t)
	t.Setenv("ADMRL_EDGEWIRE_TRUST", filepath.Join(t.TempDir(), "missing"))
	env := testkit.NewEnv([]string{"web"}, nil)
	ts, err := NewClient(ClientOptions{TrustJSON: env.TrustJSON()}).trust()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Verify(env.Signed); err != nil {
		t.Fatal(err)
	}
}
func TestReviewEnvBeatsEmbedded(t *testing.T) {
	clearTrustEnv(t)
	env := testkit.NewEnv([]string{"web"}, nil)
	f := filepath.Join(t.TempDir(), "t.json")
	os.WriteFile(f, env.TrustJSON(), 0o600)
	t.Setenv("ADMRL_EDGEWIRE_TRUST", f)
	ts, err := NewClient(ClientOptions{}).trust()
	if err != nil {
		t.Fatal(err)
	}
	// embedded live kid must NOT be in this store
	if _, err := ts.VerifySignature(grant.SignedGrant{KID: liveStandardKID}); !errors.Is(err, grant.ErrUnknown) {
		t.Fatalf("embedded leaked into override: %v", err)
	}
}
func TestReviewEmbeddedMalformed(t *testing.T) {
	clearTrustEnv(t)
	var es []map[string]string
	json.Unmarshal(embeddedTrust, &es)
	mut := map[string]func(m map[string]string){
		"kid-flip":     func(m map[string]string) { m["kid"] = "0000000000000000" },
		"scope-case":   func(m map[string]string) { m["scope"] = "Standard" },
		"scope-empty":  func(m map[string]string) { m["scope"] = "" },
		"scope-rescue": func(m map[string]string) { m["scope"] = "rescue" },
		"ed-byte": func(m map[string]string) {
			b := []byte(m["ed25519"])
			if b[0] == 'A' {
				b[0] = 'B'
			} else {
				b[0] = 'A'
			}
			m["ed25519"] = string(b)
		},
		"ml-short":   func(m map[string]string) { m["mldsa65"] = m["mldsa65"][:len(m["mldsa65"])-8] },
		"ed-missing": func(m map[string]string) { delete(m, "ed25519") },
		"ml-missing": func(m map[string]string) { delete(m, "mldsa65") },
	}
	for n, f := range mut {
		t.Run(n, func(t *testing.T) {
			c := map[string]string{}
			for k, v := range es[0] {
				c[k] = v
			}
			f(c)
			b, _ := json.Marshal([]map[string]string{c})
			withEmbedded(t, b)
			if _, err := NewClient(ClientOptions{}).trust(); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
}
func TestReviewHalfSignatures(t *testing.T) {
	env := testkit.NewEnv([]string{"web"}, nil)
	ts, _ := grant.ParseTrustJSON(env.TrustJSON())
	base := env.Signed
	if _, err := ts.Verify(base); err != nil {
		t.Fatal(err)
	}
	for n, f := range map[string]func(s *grant.SignedGrant){
		"no-mldsa": func(s *grant.SignedGrant) { s.SigMLDSA = nil },
		"no-ed":    func(s *grant.SignedGrant) { s.SigEd = nil },
		"bad-ml":   func(s *grant.SignedGrant) { s.SigMLDSA = append([]byte(nil), s.SigMLDSA...); s.SigMLDSA[0] ^= 1 },
		"bad-ed":   func(s *grant.SignedGrant) { s.SigEd = append([]byte(nil), s.SigEd...); s.SigEd[0] ^= 1 },
		"swap":     func(s *grant.SignedGrant) { s.SigEd, s.SigMLDSA = s.SigMLDSA, s.SigEd },
	} {
		s := base
		f(&s)
		if _, err := ts.Verify(s); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
	// rescue-scope key signing a standard grant
	k, _ := identity.Generate()
	r := grant.NewTrustEntry("rescue", k.Public())
	rb, _ := json.Marshal([]grant.TrustEntry{r})
	rts, _ := grant.ParseTrustJSON(rb)
	s := base
	s.KID = r.KID
	if _, err := rts.Verify(s); err == nil {
		t.Error("rescue kid accepted")
	}
}
