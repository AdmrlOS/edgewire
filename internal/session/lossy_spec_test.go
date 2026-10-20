package session

import (
	"bytes"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"testing"
)

func TestLossyCoderHasNoFixedKField(t *testing.T) {
	b, err := grant.Marshal(FECSpec{Coder: "xor"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte{0x61, 'k'}) {
		t.Fatalf("fixed k still negotiated: %x", b)
	}
}
