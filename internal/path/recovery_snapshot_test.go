package path

import (
	grant "github.com/AdmrlOS/edgewire/internal/transportcfg"
	"testing"
	"time"
)

func TestRecoverySnapshotSignedThreshold(t *testing.T) {
	p, err := NewICE(ICEConfig{Liveness: grant.LivenessFast})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	s := p.Recovery()
	if s.Disconnected != 1500*time.Millisecond || s.Keepalive != 500*time.Millisecond || s.Grace != 250*time.Millisecond {
		t.Fatalf("snapshot %+v", s)
	}
}
