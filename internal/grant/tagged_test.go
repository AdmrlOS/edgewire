package grant_test

import (
	"errors"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/sigalg"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

// spec/grant.md section 1.3: the issuer picks the version by the keys.
func TestIssuerChoosesVersionByKeys(t *testing.T) {
	for _, c := range []struct {
		client, device string
		want           int
	}{
		{sigalg.MLDSA65, sigalg.MLDSA65, grant.Version},
		{sigalg.MLDSA65, sigalg.MLDSA87, grant.VersionTagged},
		{sigalg.MLDSA87, sigalg.MLDSA65, grant.VersionTagged},
		{sigalg.MLDSA87, sigalg.MLDSA87, grant.VersionTagged},
	} {
		e := testkit.NewEnvAlg(c.client, c.device, []string{"web"}, nil)
		g, err := e.Trust.Verify(e.Signed)
		if err != nil {
			t.Fatalf("%s/%s: %v", c.client, c.device, err)
		}
		if v, _ := grant.PeekVersion(e.Signed.Grant); v != c.want || g.V != c.want {
			t.Fatalf("%s/%s: version %d, want %d", c.client, c.device, v, c.want)
		}
		tagged := c.want == grant.VersionTagged
		if g.ClientPub.Tagged() != tagged || g.DevicePub.Tagged() != tagged {
			t.Fatal("key form does not follow the version")
		}
		if !g.ClientPub.Equal(e.ClientKey.Public()) || !g.DevicePub.Equal(e.DeviceKey.Public()) {
			t.Fatal("keys changed")
		}
		if g.ClientPub.Alg() != c.client || g.DevicePub.Alg() != c.device {
			t.Fatal("algorithms")
		}
		// Successors keep the version (immutable fields).
		nu := *g
		nu.Rev, nu.EXP = 2, g.EXP+60
		sg, err := e.Issuer.Sign(&nu)
		if err != nil {
			t.Fatal(err)
		}
		n, err := e.Trust.Verify(sg)
		if err != nil || !grant.Immutable(g, n) {
			t.Fatalf("successor: %v", err)
		}
	}
}

func TestTaggedGrantFormRules(t *testing.T) {
	e := testkit.NewEnvAlg(sigalg.MLDSA65, sigalg.MLDSA87, []string{"web"}, nil)
	// Version 5 with a legacy-form key, version 3 with tagged keys: invalid.
	legacy := rawMap(t, e, func(m map[string]any) {
		cp := m["client_pub"].(map[any]any)
		pq := cp["pq"].(map[any]any)
		m["client_pub"] = map[string]any{"ed25519": cp["ed25519"], "mldsa65": pq["key"]}
	})
	v3 := rawMap(t, e, func(m map[string]any) { m["v"] = uint64(3) })
	extra := rawMap(t, e, func(m map[string]any) {
		m["device_pub"].(map[any]any)["mldsa65"] = []byte{1}
	})
	pqExtra := rawMap(t, e, func(m map[string]any) {
		m["device_pub"].(map[any]any)["pq"].(map[any]any)["x"] = uint64(1)
	})
	slh := rawMap(t, e, func(m map[string]any) {
		m["device_pub"].(map[any]any)["pq"].(map[any]any)["alg"] = sigalg.SLHDSASHA2192s
	})
	for name, sg := range map[string]grant.SignedGrant{"v5 legacy client_pub": legacy, "v3 tagged keys": v3, "both forms": extra, "pq extra key": pqExtra, "pq SLH-DSA": slh} {
		if _, err := e.Trust.Verify(sg); !errors.Is(err, grant.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// In memory: a version 3 grant holding an ML-DSA-87 key, and a version 5
	// grant holding a legacy-form key, fail Validate.
	g3 := *e.Grant
	g3.V = grant.Version
	if g3.Validate() == nil {
		t.Fatal("v3 with tagged keys")
	}
	g5 := *e.Grant
	g5.ClientPub, _ = g5.ClientPub.LegacyForm()
	if g5.Validate() == nil {
		t.Fatal("v5 with a legacy-form key")
	}
}

// A version this implementation does not know is a typed error (and still
// GRANT_INVALID); a device answers UNSUPPORTED before verification.
func TestUnknownGrantVersionIsTyped(t *testing.T) {
	e := testkit.NewEnv([]string{"web"}, nil)
	for _, v := range []uint64{2, 4, 6} {
		sg := rawMap(t, e, func(m map[string]any) { m["v"] = v })
		_, err := e.Trust.Verify(sg)
		var ve *grant.VersionError
		if !errors.As(err, &ve) || ve.V != v || ve.Object != "grant" || !errors.Is(err, grant.ErrUnsupportedVersion) || !errors.Is(err, grant.ErrInvalid) {
			t.Errorf("v %d: %v", v, err)
		}
		if p, ok := grant.PeekVersion(sg.Grant); !ok || grant.Supported(p) {
			t.Errorf("v %d supported", v)
		}
	}
	if got := grant.SupportedVersions(); len(got) != 2 || got[0] != 3 || got[1] != 5 {
		t.Fatalf("supported %v", got)
	}
}

// Issuer keys stay ML-DSA-65: the envelope has no tagged signature field.
func TestIssuerKeyMustBeMLDSA65(t *testing.T) {
	k, _ := identity.GenerateAlg(sigalg.MLDSA87)
	if _, err := grant.NewIssuer(k).SignRaw([]byte{0xa0}); err == nil {
		t.Fatal("ML-DSA-87 issuer signed")
	}
}

// FuzzDecodeTaggedGrant: grant decoding never panics, and a decoded grant
// that validates has keys in its version's form.
func FuzzDecodeTaggedGrant(f *testing.F) {
	for _, c := range [][2]string{{sigalg.MLDSA65, sigalg.MLDSA65}, {sigalg.MLDSA65, sigalg.MLDSA87}} {
		f.Add(testkit.NewEnvAlg(c[0], c[1], []string{"web"}, nil).Signed.Grant)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		g, err := grant.DecodeSigned(grant.SignedGrant{Grant: b})
		if err != nil {
			return
		}
		tagged := g.V == grant.VersionTagged
		if g.ClientPub.Tagged() != tagged || g.DevicePub.Tagged() != tagged || g.ClientPub.Validate() != nil || g.DevicePub.Validate() != nil {
			t.Fatalf("accepted v%d with keys in the wrong form", g.V)
		}
	})
}

// Client rule 8 and device rule 9 compare keys across forms.
func TestTaggedGrantClientAndDeviceKeys(t *testing.T) {
	e := testkit.NewEnvAlg(sigalg.MLDSA65, sigalg.MLDSA87, []string{"web"}, nil)
	g, err := e.Trust.Verify(e.Signed)
	if err != nil {
		t.Fatal(err)
	}
	if !e.ClientKey.Public().Equal(g.ClientPub) || e.ClientKey.Public().Tagged() || !g.ClientPub.Tagged() {
		t.Fatal("client key comparison across forms")
	}
	other, _ := identity.GenerateAlg(sigalg.MLDSA87)
	if other.Public().Equal(g.DevicePub) {
		t.Fatal("another device key matched")
	}
	if g.EXP-g.NBF > int64(grant.MaxLifetime/time.Second) {
		t.Fatal("lifetime")
	}
}
