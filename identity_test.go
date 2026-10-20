package edgewire

import (
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/session"
	"reflect"
	"testing"
)

type identitySession struct {
	session.Session
	value session.IdentityInfo
}

func (s identitySession) Identity() session.IdentityInfo { return s.value }
func TestIdentitySnapshotCopiesAndFollowsReplacement(t *testing.T) {
	k, _ := identity.Generate()
	p := k.Public()
	c := &Conn{p: &pooled{s: identitySession{value: session.IdentityInfo{SID: "first", Verified: true, Client: p, Device: p, Issuer: p, IssuerKID: "verified-kid"}}}}
	first := c.Identity()
	if !first.Verified || first.SID != "first" || first.IssuerKID != "verified-kid" {
		t.Fatal(first)
	}
	for _, key := range []*PublicIdentity{&first.Client, &first.Device, &first.Issuer} {
		key.Ed25519.Bytes[0] ^= 255
		key.MLDSA65.Bytes[0] ^= 255
	}
	if reflect.DeepEqual(first, c.Identity()) || c.Identity().Client.Ed25519.Bytes[0] != p.Ed25519[0] {
		t.Fatal("snapshot aliases internal bytes")
	}
	c.recoveryMu.Lock()
	c.replacement = &Conn{p: &pooled{s: identitySession{value: session.IdentityInfo{SID: "second", IssuerKID: "new-kid", Verified: true, Client: p, Device: p, Issuer: p}}}}
	c.recoveryMu.Unlock()
	if c.Identity().SID != "second" {
		t.Fatal("stale recovered identity")
	}
	c.recoveryMu.Lock()
	c.replacement = nil
	c.recovering = make(chan struct{})
	c.recoveryMu.Unlock()
	if c.Identity().Verified {
		t.Fatal("recovering handle claims old verified binding")
	}
}
func TestClosedHandleIdentityUnavailable(t *testing.T) {
	k, _ := identity.Generate()
	p := k.Public()
	c := &Conn{closed: true, p: &pooled{s: identitySession{value: session.IdentityInfo{SID: "still-pooled", IssuerKID: "kid", Verified: true, Client: p, Device: p, Issuer: p}}}}
	if c.Identity().Verified {
		t.Fatal("closed handle claims live pooled binding")
	}
}
func TestIdentityUnavailable(t *testing.T) {
	if (&Conn{}).Identity().Verified {
		t.Fatal("unverified connection")
	}
}
