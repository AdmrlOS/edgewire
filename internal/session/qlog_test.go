package session

import (
	"github.com/AdmrlOS/edgewire/internal/grant"
	"testing"
)

func TestQUICQlogDiagnosticsAvailable(t *testing.T) {
	c := new(Config)
	if c.qconfig(grant.Params{}).Tracer == nil {
		t.Fatal("QLOGDIR cannot expose congestion metrics without tracer")
	}
}
