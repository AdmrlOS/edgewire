package session

import (
	"github.com/AdmrlOS/edgewire/internal/grant"
	"testing"
)

func TestLocalWindowCeilingValidation(t *testing.T) {
	cfg := Config{WindowCeiling: 1}
	if cfg.validateCongestionControl() == nil {
		t.Fatal("sub-minimum receiver window accepted")
	}
}

func TestLocalWindowCeiling(t *testing.T) {
	p, err := grant.Resolve(grant.PresetDefault, grant.TransportParams{StreamWindowMax: 8 << 20, ConnWindowMax: 16 << 20}, grant.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{WindowCeiling: 1 << 20}
	q := cfg.qconfig(p)
	if q.MaxStreamReceiveWindow != 1<<20 || q.MaxConnectionReceiveWindow != 1<<20 || q.InitialConnectionReceiveWindow > 1<<20 {
		t.Fatalf("local cap ignored: %+v", q)
	}
	cfg.WindowCeiling = 32 << 20
	q = cfg.qconfig(p)
	if q.MaxStreamReceiveWindow != 8<<20 || q.MaxConnectionReceiveWindow != 16<<20 {
		t.Fatal("local cap raised signed ceilings")
	}
}
