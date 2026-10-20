// Package layering enforces DESIGN.md section 11: the customer path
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
		"./internal/session", "./internal/forward", "./internal/path", "./cmd/ewproxy",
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
