// Package layering enforces that the customer path
// never links the rescue code (NATS packet path, stdio targets, rescue apps).
package layering

import (
	"os/exec"
	"strings"
	"testing"
)

const mod = "github.com/AdmrlOS/edgewire"

// deps returns the transitive imports of pkg, or ok=false if pkg does not
// exist yet (the root package and platform/device arrive in later phases).
func deps(t *testing.T, pkg string) (out []string, ok bool) {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", pkg)
	cmd.Dir = "../.."
	b, err := cmd.CombinedOutput()
	if err != nil {
		if strings.Contains(string(b), "no Go files") || strings.Contains(string(b), "directory not found") ||
			strings.Contains(string(b), "no required module provides package") || strings.Contains(string(b), "matched no packages") {
			return nil, false
		}
		t.Fatalf("go list -deps %s: %v\n%s", pkg, err, b)
	}
	return strings.Fields(string(b)), true
}

func TestCustomerPathDoesNotImportRescue(t *testing.T) {
	for _, pkg := range []string{
		".", "./platform/device", "./internal/grant", "./internal/identity", "./platform/issuer",
		"./platform/meter", "./internal/signal", "./internal/client", "./internal/server",
		"./internal/session", "./internal/forward", "./internal/path", "./internal/trustchain", "./cmd/ewproxy",
		"./internal/lancred", "./internal/lanauth", "./internal/lanpolicy", "./internal/discovery",
	} {
		ds, ok := deps(t, pkg)
		if !ok {
			t.Logf("%s: not present yet, skipped", pkg)
			continue
		}
		for _, d := range ds {
			if strings.HasPrefix(d, mod+"/internal/rescue") || d == mod+"/platform/rescue" || (pkg == "." && (d == mod+"/platform/device" || d == mod+"/platform/issuer")) {
				t.Errorf("%s imports %s", pkg, d)
			}
		}
	}
}

// Only the rescue packages may import the rescue packages.
func TestRescueImportedOnlyByRescue(t *testing.T) {
	b, err := exec.Command("go", "list", "-f", "{{.ImportPath}} {{join .Imports \" \"}}", mod+"/...").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Fields(line)
		if strings.HasPrefix(f[0], mod+"/internal/rescue") || f[0] == mod+"/platform/rescue" || f[0] == mod+"/internal/layering" {
			continue
		}
		for _, imp := range f[1:] {
			if strings.HasPrefix(imp, mod+"/internal/rescue") {
				t.Errorf("%s imports %s", f[0], imp)
			}
		}
	}
}

// trustchain is mirrored into the private platform for both scopes, so it
// stays neutral: only grant, identity, sigalg and wirecodec among module
// packages.
func TestTrustchainIsNeutral(t *testing.T) {
	ds, ok := deps(t, "./internal/trustchain")
	if !ok {
		t.Fatal("internal/trustchain missing")
	}
	allowed := map[string]bool{mod + "/internal/trustchain": true, mod + "/internal/grant": true, mod + "/internal/identity": true,
		mod + "/internal/wirecodec": true, mod + "/internal/sessionpolicy": true, mod + "/internal/transportcfg": true,
		mod + "/internal/sigalg": true, mod + "/internal/sigalg/slhdsa": true}
	for _, d := range ds {
		if strings.HasPrefix(d, mod+"/") && !allowed[d] {
			t.Errorf("internal/trustchain links %s", d)
		}
	}
}

// The LAN packages are mirrored into the private platform (device and
// rescue LAN), so they stay neutral: no root SDK, platform or rescue
// imports, and only these module packages.
func TestLANPackagesAreNeutral(t *testing.T) {
	allowed := map[string]map[string]bool{
		"./internal/lanauth":   {"identity": true, "sigalg": true, "sigalg/slhdsa": true, "wirecodec": true},
		"./internal/lancred":   {"grant": true, "identity": true, "trustchain": true, "wirecodec": true, "sessionpolicy": true, "transportcfg": true, "sigalg": true, "sigalg/slhdsa": true},
		"./internal/lanpolicy": {"lancred": true, "grant": true, "identity": true, "trustchain": true, "wirecodec": true, "sessionpolicy": true, "transportcfg": true, "sigalg": true, "sigalg/slhdsa": true},
		"./internal/discovery": {"lancred": true, "grant": true, "identity": true, "trustchain": true, "wirecodec": true, "sessionpolicy": true, "transportcfg": true, "sigalg": true, "sigalg/slhdsa": true},
	}
	for pkg, ok := range allowed {
		ds, present := deps(t, pkg)
		if !present {
			t.Fatalf("%s missing", pkg)
		}
		self := mod + "/" + strings.TrimPrefix(pkg, "./")
		for _, d := range ds {
			if !strings.HasPrefix(d, mod) || d == self {
				continue
			}
			if d == mod || !strings.HasPrefix(d, mod+"/internal/") || !ok[strings.TrimPrefix(d, mod+"/internal/")] {
				t.Errorf("%s links %s", pkg, d)
			}
		}
	}
}

// The session engine reaches LAN Auth through lanauth only: no credential
// format, trust chain or grant verifier enters it.
func TestSessionDoesNotLinkLANCredentials(t *testing.T) {
	ds, _ := deps(t, "./internal/session")
	for _, d := range ds {
		switch d {
		case mod + "/internal/lancred", mod + "/internal/trustchain", mod + "/internal/grant", mod + "/internal/discovery":
			t.Errorf("internal/session links %s", d)
		}
	}
}
