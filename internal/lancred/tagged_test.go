package lancred_test

import (
	"errors"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/lancred"
	"github.com/AdmrlOS/edgewire/internal/sigalg"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
	"github.com/AdmrlOS/edgewire/internal/wirecodec"
)

// spec/lan.md sections 2.1 and 3.1: an ML-DSA-87 device or holder key gets a
// version 2 body with the key in the tagged form; the issuer picks it.
func TestVersion2Bodies(t *testing.T) {
	now := time.Now()
	e := testkit.NewLANEnvAlg(now, 47740, sigalg.MLDSA87, sigalg.MLDSA87)
	ic := e.Issuer.IC
	cert, err := lancred.VerifyDeviceCert(e.Chain(), e.Cert, &ic, now)
	if err != nil {
		t.Fatal(err)
	}
	if cert.V != lancred.VersionTagged || !cert.DevicePub.Tagged() || !cert.DevicePub.Equal(e.DeviceKey.Public()) {
		t.Fatalf("cert v %d", cert.V)
	}
	cred, _, err := lancred.VerifyCredential(e.Chain(), e.Cred, &ic, now)
	if err != nil {
		t.Fatal(err)
	}
	if cred.V != lancred.VersionTagged || !cred.HolderPub.Equal(e.HolderKey.Public()) || cred.Admit(cert, 0, nil) != nil {
		t.Fatalf("cred v %d", cred.V)
	}
	// The envelope stays version 1, signed by the ML-DSA-65 issuer.
	if e.Cert.Sigs != nil || len(e.Cert.SigMLDSA65) != 3309 {
		t.Fatal("envelope changed")
	}
	// An ML-DSA-65 key keeps version 1, unchanged.
	old := testkit.NewLANEnv(now, 47740)
	if c, _ := lancred.DecodeDeviceCert(old.Cert.Body); c.V != lancred.Version || c.DevicePub.Tagged() {
		t.Fatal("ML-DSA-65 certificate is not version 1")
	}
}

func resign(t *testing.T, e *testkit.LANEnv, body []byte, domain string) trustchain.SignedObject {
	t.Helper()
	o, err := trustchain.SignObject(e.Issuer.Key, domain, body)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func edit(t *testing.T, body []byte, f func(map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := wirecodec.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	b, err := wirecodec.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVersionAndFormMustMatch(t *testing.T) {
	now := time.Now()
	e87 := testkit.NewLANEnvAlg(now, 47740, sigalg.MLDSA87, sigalg.MLDSA87)
	e65 := testkit.NewLANEnv(now, 47740)
	v := func(n uint64) func(map[string]any) { return func(m map[string]any) { m["v"] = n } }
	cases := map[string]struct {
		e      *testkit.LANEnv
		cred   bool
		set    func(map[string]any)
		sentry error
	}{
		"cert v1 with a tagged key": {e87, false, v(1), lancred.ErrMalformed},
		"cert v2 with a legacy key": {e65, false, v(2), lancred.ErrMalformed},
		"cred v1 with a tagged key": {e87, true, v(1), lancred.ErrMalformed},
		"cred v3":                   {e65, true, v(3), lancred.ErrBounds},
		"cert v3":                   {e65, false, v(3), lancred.ErrBounds},
	}
	for name, c := range cases {
		var err error
		ic := c.e.Issuer.IC
		if c.cred {
			o := resign(t, c.e, edit(t, c.e.Cred.Body, c.set), lancred.DomainCredential)
			_, _, err = lancred.VerifyCredential(c.e.Chain(), o, &ic, now)
		} else {
			o := resign(t, c.e, edit(t, c.e.Cert.Body, c.set), lancred.DomainDeviceCert)
			_, err = lancred.VerifyDeviceCert(c.e.Chain(), o, &ic, now)
		}
		if !errors.Is(err, c.sentry) {
			t.Errorf("%s: %v", name, err)
		}
		if name == "cred v3" || name == "cert v3" {
			var ve *grant.VersionError
			if !errors.As(err, &ve) || ve.V != 3 || !errors.Is(err, grant.ErrUnsupportedVersion) {
				t.Errorf("%s: not a version error: %v", name, err)
			}
		}
	}
	// In memory: version and key form must agree.
	c := *e87.CertBody
	c.V = lancred.Version
	if !errors.Is(c.Check(), lancred.ErrBounds) {
		t.Fatal("v1 with a tagged key passed Check")
	}
}

// FuzzDecodeTaggedBodies: body decoding never panics, and a body that
// passes Check has its key in its version's form.
func FuzzDecodeTaggedBodies(f *testing.F) {
	for _, alg := range []string{sigalg.MLDSA65, sigalg.MLDSA87} {
		e := testkit.NewLANEnvAlg(time.Now(), 47740, alg, alg)
		f.Add(e.Cert.Body)
		f.Add(e.Cred.Body)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if c, err := lancred.DecodeDeviceCert(b); err == nil && c.Check() == nil && c.DevicePub.Tagged() != (c.V == lancred.VersionTagged) {
			t.Fatal("certificate key form")
		}
		if c, err := lancred.DecodeCredential(b); err == nil && c.Check() == nil && c.HolderPub.Tagged() != (c.V == lancred.VersionTagged) {
			t.Fatal("credential key form")
		}
	})
}

func TestIssuerKeyMustBeMLDSA65(t *testing.T) {
	k, _ := identity.GenerateAlg(sigalg.MLDSA87)
	if _, err := trustchain.SignObject(k, lancred.DomainCredential, []byte{0xa0}); err == nil {
		t.Fatal("ML-DSA-87 issuer signed a version 1 envelope")
	}
}
