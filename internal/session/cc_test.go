package session

import (
	"github.com/AdmrlOS/edgewire/internal/grant"
	"testing"
)

func TestCongestionControlSelection(t *testing.T) {
	for _, mode := range []string{"", "bbr", "cubic"} {
		cfg := Config{CongestionControl: mode}
		q := cfg.qconfig(grant.Params{})
		if (q.CongestionControl != nil) != (mode != "cubic") {
			t.Fatalf("mode %q factory mismatch", mode)
		}
	}
	cfg := Config{CongestionControl: "reno"}
	if err := cfg.validateCongestionControl(); err == nil {
		t.Fatal("unknown controller accepted")
	}
}
