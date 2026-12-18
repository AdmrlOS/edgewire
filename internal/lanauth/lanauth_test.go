package lanauth

import (
	"bytes"
	"strings"
	"testing"

	"github.com/AdmrlOS/edgewire/internal/identity"
)

func TestSIDAndRoundTrip(t *testing.T) {
	sid, err := SID(func(l string, c []byte, n int) ([]byte, error) {
		if l != SIDLabel || c != nil || n != 10 {
			t.Fatalf("%q %v %d", l, c, n)
		}
		return bytes.Repeat([]byte{0xab}, 10), nil
	})
	if err != nil || sid != "lw_abababababababababab" {
		t.Fatal(sid, err)
	}
	if _, err := SID(func(string, []byte, int) ([]byte, error) { return []byte{1}, nil }); err == nil {
		t.Fatal("short exporter")
	}
	holder, _ := identity.Generate()
	dev, _ := identity.Generate()
	exp := bytes.Repeat([]byte{7}, 64)
	a, b := []byte("spki-a"), []byte("spki-b")
	cin := Input{Role: identity.RoleClient, SID: sid, CredBody: []byte("cred"), SignerSPKI: a, PeerSPKI: b, Exporter: exp}
	ca, err := Build(holder, cin, &Object{Body: []byte("cred")}, nil, Object{})
	if err != nil {
		t.Fatal(err)
	}
	dview := Input{Role: identity.RoleDevice, SID: sid, CredBody: []byte("cred"), CertBody: []byte("cert"), SignerSPKI: b, PeerSPKI: a, Exporter: exp}
	if err := Verify(ca, identity.RoleClient, holder.Public(), dview); err != nil {
		t.Fatal(err)
	}
	if err := Verify(ca, identity.RoleClient, dev.Public(), dview); err == nil {
		t.Fatal("wrong key")
	}
	if err := Verify(ca, identity.RoleDevice, holder.Public(), dview); err == nil {
		t.Fatal("role confusion")
	}
	da, err := Build(dev, dview, nil, &Object{Body: []byte("cert")}, Object{})
	if err != nil {
		t.Fatal(err)
	}
	cview := cin
	cview.CertBody = []byte("cert")
	if err := Verify(da, identity.RoleDevice, dev.Public(), cview); err != nil {
		t.Fatal(err)
	}
	// A reflected client message never verifies as the device's.
	ca.Role, ca.Cert, ca.Cred = identity.RoleDevice, &Object{Body: []byte("cert")}, nil
	if err := Verify(ca, identity.RoleDevice, holder.Public(), cview); err == nil {
		t.Fatal("reflection")
	}
	m, _ := cin.Bytes()
	if !strings.HasPrefix(string(m), Domain+"client"+sid) || len(m) != len(Domain)+6+len(sid)+128+64 {
		t.Fatal("layout")
	}
	if _, err := (Input{Role: identity.RoleClient, CertBody: []byte{}, Exporter: exp}).Bytes(); err == nil {
		t.Fatal("client with cert")
	}
}
