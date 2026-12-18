package lanauth

import (
	"bytes"
	"testing"

	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/sigalg"
	"github.com/AdmrlOS/edgewire/internal/wirecodec"
)

// spec/lan.md section 4.4: an ML-DSA-87 signer sends LANAuth version 2
// (sig_pq instead of sig_mldsa65); an ML-DSA-65 signer keeps version 1.
func TestLANAuthVersion2(t *testing.T) {
	dev, _ := identity.GenerateAlg(sigalg.MLDSA87)
	holder, _ := identity.Generate()
	exp := bytes.Repeat([]byte{7}, 64)
	a, b := []byte("spki-a"), []byte("spki-b")
	sid := "lw_abababababababababab"
	dview := Input{Role: identity.RoleDevice, SID: sid, CredBody: []byte("cred"), CertBody: []byte("cert"), SignerSPKI: b, PeerSPKI: a, Exporter: exp}
	da, err := Build(dev, dview, nil, &Object{Body: []byte("cert")}, Object{})
	if err != nil {
		t.Fatal(err)
	}
	enc, err := wirecodec.Marshal(da)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := wirecodec.Unmarshal(enc, &raw); err != nil || raw["sig_pq"] == nil || raw["sig_mldsa65"] != nil {
		t.Fatalf("version 2 shape: %v", err)
	}
	var back LANAuth
	if err := wirecodec.Unmarshal(enc, &back); err != nil {
		t.Fatal(err)
	}
	cview := Input{Role: identity.RoleClient, SID: sid, CredBody: []byte("cred"), CertBody: []byte("cert"), SignerSPKI: a, PeerSPKI: b, Exporter: exp}
	if err := Verify(back, identity.RoleDevice, dev.Public(), cview); err != nil {
		t.Fatal(err)
	}
	if err := Verify(back, identity.RoleDevice, holder.Public(), cview); err == nil {
		t.Fatal("verified with another key")
	}
	// The version 1 form of the same message (sig_pq dropped) never verifies
	// for an ML-DSA-87 key.
	back.SigMLDSA65, back.SigPQ = back.SigPQ.Sig, nil
	if err := Verify(back, identity.RoleDevice, dev.Public(), cview); err == nil {
		t.Fatal("version 1 form accepted for an ML-DSA-87 key")
	}
	// An ML-DSA-65 holder keeps version 1 bytes.
	cin := Input{Role: identity.RoleClient, SID: sid, CredBody: []byte("cred"), SignerSPKI: a, PeerSPKI: b, Exporter: exp}
	ca, err := Build(holder, cin, &Object{Body: []byte("cred")}, nil, Object{})
	if err != nil || ca.SigPQ != nil {
		t.Fatal("ML-DSA-65 holder sent version 2")
	}
	old := struct {
		Role       identity.Role `cbor:"role"`
		Cred       *Object       `cbor:"cred,omitempty"`
		Cert       *Object       `cbor:"cert,omitempty"`
		IC         Object        `cbor:"ic"`
		SigEd25519 []byte        `cbor:"sig_ed25519"`
		SigMLDSA65 []byte        `cbor:"sig_mldsa65"`
	}{ca.Role, ca.Cred, ca.Cert, ca.IC, ca.SigEd25519, ca.SigMLDSA65}
	e1, _ := wirecodec.Marshal(ca)
	e2, _ := wirecodec.Marshal(old)
	if !bytes.Equal(e1, e2) {
		t.Fatal("version 1 LANAuth bytes changed")
	}
}
