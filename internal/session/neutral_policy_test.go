package session

import (
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestEngineHasNoConcreteAuthorizationDependency(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range f.Imports {
			if strings.Contains(im.Path.Value, "/grant\"") {
				t.Errorf("neutral session imports customer grant: %s", e.Name())
			}
		}
	}
}
