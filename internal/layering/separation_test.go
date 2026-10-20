package layering

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRootSDKHasNoPlatformDependency(t *testing.T) {
	ds, ok := deps(t, ".")
	if !ok {
		t.Fatal("root SDK missing")
	}
	for _, d := range ds {
		if strings.HasPrefix(d, mod+"/platform/") || strings.Contains(d, "admiral-edgewire-platform") {
			t.Errorf("root SDK links private/platform package %s", d)
		}
	}
}

func TestCustomerSchemasHaveNoRescueFields(t *testing.T) {
	for _, pkg := range []string{"grant", "signal"} {
		dir := filepath.Join("..", pkg)
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Errorf("customer %s must be internal: %v", pkg, err)
			continue
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, e.Name()), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.Field:
					for _, name := range x.Names {
						if name.Name == "NATS" || name.Name == "Pkt" {
							t.Errorf("%s has private field %s", pkg, name.Name)
						}
					}
				case *ast.ValueSpec:
					for _, name := range x.Names {
						if name.Name == "TPkt" || name.Name == "ScopeRescue" || name.Name == "PresetRescue" {
							t.Errorf("%s has private constant %s", pkg, name.Name)
						}
					}
				}
				return true
			})
		}
	}
}
