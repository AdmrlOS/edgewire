package grant_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/AdmrlOS/edgewire/grant"
)

func TestWorkloadServiceNameRoundTrip(t *testing.T) {
	e := base()
	for _, tc := range []struct {
		name  string
		valid bool
	}{
		{strings.Repeat("a", 63), true}, {strings.Repeat("a", 64), true}, {strings.Repeat("a", 65), false},
		{"a", true}, {"web_2-prod", true}, {"", false}, {"1web", false}, {"Web", false}, {"web.api", false},
		{"-web", false}, {"_web", false}, {"web\n", false}, {"wéb", false}, {"ssh", false}, {"exec", false}, {"debug", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := *e.Grant
			g.Targets = []string{tc.name}
			sg, err := e.Issuer.Sign(&g)
			if !tc.valid {
				if !errors.Is(err, grant.ErrInvalid) {
					t.Fatalf("Sign accepted invalid name: %v", err)
				}
				if _, err = e.Trust.Verify(rawSigned(t, e.Issuer, &g)); !errors.Is(err, grant.ErrInvalid) {
					t.Fatalf("Verify accepted signed invalid name: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			wire, err := grant.Marshal(sg)
			if err != nil {
				t.Fatal(err)
			}
			var decoded grant.SignedGrant
			if err = grant.Unmarshal(wire, &decoded); err != nil {
				t.Fatal(err)
			}
			got, err := e.Trust.Verify(decoded)
			if err != nil {
				t.Fatal(err)
			}
			if got.Targets[0] != tc.name {
				t.Fatalf("name changed: %q", got.Targets[0])
			}
		})
	}
}
