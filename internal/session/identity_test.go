package session

import (
	"context"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"reflect"
	"testing"
	"time"
)

func TestIdentityRequiresAuthAndRetainsInitialRenewalBinding(t *testing.T) {
	env := testkit.NewEnv([]string{"echo"}, nil)
	cp, _ := testkit.MemPair(t)
	pre, err := newConn(Config{Key: env.ClientKey, Policy: grant.NewSessionPolicy(env.Trust, env.Signed, nil), Path: cp, ALPN: ALPNStandard}, identity.RoleClient)
	if err != nil {
		t.Fatal(err)
	}
	defer pre.abort()
	if pre.Identity().Verified {
		t.Fatal("before Auth verified")
	}
	p := mustPair(t, pairOpts{})
	first := p.cli.Identity()
	if !first.Verified || first.IssuerKID != p.env.Signed.KID || !first.Client.Equal(p.env.ClientKey.Public()) || !first.Device.Equal(p.env.DeviceKey.Public()) {
		t.Fatal("wrong authenticated identity")
	}
	issuer, err := p.env.Trust.VerifySignature(p.env.Signed)
	if err != nil || !first.Issuer.Equal(issuer.Pub) {
		t.Fatal("issuer not from verifier")
	}
	mutated := p.cli.Identity()
	mutated.Client.Ed25519[0] ^= 255
	mutated.Device.MLDSA65[0] ^= 255
	mutated.Issuer.MLDSA65[0] ^= 255
	if !reflect.DeepEqual(first, p.cli.Identity()) {
		t.Fatal("alias")
	}
	next := *p.env.Grant
	next.Rev++
	next.EXP += int64(time.Minute / time.Second)
	sg, err := p.env.Issuer.Sign(&next)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.cli.RenewGrant(context.Background(), sg); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, p.cli.Identity()) {
		t.Fatal("renewal changed initial Auth binding")
	}
	p.cli.Close(OK, "")
	if p.cli.Identity().Verified {
		t.Fatal("closed binding verified")
	}
}
func TestInvalidSignatureHasNoVerifiedIdentity(t *testing.T) {
	env := testkit.NewEnv([]string{"echo"}, nil)
	env.Signed.SigMLDSA[0] ^= 255
	cp, _ := testkit.MemPair(t)
	c, err := newConn(Config{Key: env.ClientKey, Policy: grant.NewSessionPolicy(env.Trust, env.Signed, nil), Path: cp, ALPN: ALPNStandard}, identity.RoleClient)
	if err == nil || c != nil {
		t.Fatal("invalid signature returned session")
	}
	if (&Conn{}).Identity().Verified {
		t.Fatal("zero connection verified")
	}
}
