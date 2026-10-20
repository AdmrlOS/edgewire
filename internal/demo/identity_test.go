package demo

import (
	"bytes"
	"encoding/base64"
	"github.com/AdmrlOS/edgewire"
	"strings"
	"testing"
)

func TestPublicKeyOutputOptIn(t *testing.T) {
	key := edgewire.PublicIdentity{SHA256: "hybrid-fingerprint", Ed25519: edgewire.PublicKeyInfo{Algorithm: "Ed25519", SHA256: "ed-fingerprint", Bytes: []byte("public-classical")}, MLDSA65: edgewire.PublicKeyInfo{Algorithm: "ML-DSA-65", SHA256: "ml-fingerprint", Bytes: []byte("public-pqc")}}
	in := edgewire.IdentityInfo{SID: "fixture-sid", IssuerKID: "fixture-kid", Verified: true, Client: key, Device: key, Issuer: key}
	for _, show := range []bool{false, true} {
		var out bytes.Buffer
		if err := WriteIdentity(&out, in, show); err != nil {
			t.Fatal(err)
		}
		s := out.String()
		for _, text := range []string{"Ed25519", "ML-DSA-65", "ed-fingerprint", "ml-fingerprint", "hybrid-fingerprint", "verified=true"} {
			if !strings.Contains(s, text) {
				t.Fatalf("missing %s", text)
			}
		}
		for _, b := range [][]byte{key.Ed25519.Bytes, key.MLDSA65.Bytes} {
			if strings.Contains(s, base64.URLEncoding.EncodeToString(b)) != show {
				t.Fatal("public key opt-in not respected")
			}
		}
		for _, bad := range []string{"PRIVATE KEY", "JWT=", "seed=", "exporter=", "traffic_secret="} {
			if strings.Contains(s, bad) {
				t.Fatal("secret output")
			}
		}
	}
	var out bytes.Buffer
	if err := WriteIdentity(&out, edgewire.IdentityInfo{}, true); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "public_key=") || strings.Contains(out.String(), "verified=true") {
		t.Fatal("unverified output labelled verified")
	}
}
