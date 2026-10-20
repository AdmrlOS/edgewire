package session

import (
	"encoding/hex"
	"testing"
)

func TestCauchyParityVector(t *testing.T) {
	c, _ := newCauchy(2, 2)
	p, _ := c.Encode([][]byte{shard([]byte("ab")), shard([]byte("cd"))})
	if got := hex.EncodeToString(p[0]); got != "00d229f3" {
		t.Fatal(got)
	}
	partial, _ := c.Encode([][]byte{shard([]byte("ab")), make([]byte, 4)})
	if got := hex.EncodeToString(partial[0]); got != "006cb9e3" {
		t.Fatal("partial vector", got)
	}
}
