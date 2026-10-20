package grant_test

import (
	"github.com/AdmrlOS/edgewire/internal/grant"
	"testing"
)

func TestAdaptiveWindowCeilings(t *testing.T) {
	for _, name := range []string{grant.PresetDefault, grant.PresetLowLatency, grant.PresetBulk} {
		p, err := grant.Resolve(name, grant.TransportParams{}, grant.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if p.StreamWindowMax != 256<<20 || p.ConnWindowMax != 512<<20 {
			t.Fatalf("%s retains a fixed WAN window: %+v", name, p)
		}
		if p.StreamWindowInit > 1<<20 {
			t.Fatalf("%s preallocates bulk capacity", name)
		}
	}
	p, err := grant.Resolve(grant.PresetDefault, grant.TransportParams{StreamWindowMax: 128 << 10, ConnWindowMax: 256 << 10}, grant.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if p.StreamWindowInit > 128<<10 || p.StreamWindowMax != 128<<10 || p.ConnWindowMax != 256<<10 {
		t.Fatalf("signed caps not enforced: %+v", p)
	}
}
