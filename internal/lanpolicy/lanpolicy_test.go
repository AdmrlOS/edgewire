package lanpolicy

import (
	"errors"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/sessionpolicy"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

func TestPolicy(t *testing.T) {
	e := testkit.NewLANEnv(time.Now(), 47740, "b", "a")
	p := New("lw_00112233445566778899", e.CredBody, e.Cred.Body, e.Cred.KID, e.Issuer.Key.Public(), e.DeviceKey.Public())
	s, err := p.Initial()
	if err != nil || s.SID != "lw_00112233445566778899" || !s.ClientPub.Equal(e.HolderKey.Public()) || !s.DevicePub.Equal(e.DeviceKey.Public()) ||
		s.EXP != e.CredBody.EXP || len(s.Targets) != 2 || s.Params.MaxIncomingStreams != 256 || string(s.Transcript) != string(e.Cred.Body) {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := p.Check(sessionpolicy.Credential{}, time.Now()); !errors.Is(err, sessionpolicy.ErrUnsupported) {
		t.Fatal(err)
	}
	if _, _, _, err := p.Accept(sessionpolicy.Credential{}, time.Now()); !errors.Is(err, sessionpolicy.ErrUnsupported) {
		t.Fatal(err)
	}
	if _, err := New("x", nil, nil, "", e.HolderKey.Public(), e.HolderKey.Public()).Initial(); err == nil {
		t.Fatal("nil credential")
	}
}
