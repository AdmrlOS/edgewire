package sigalg

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
)

// The frozen admrl-core sigverify vectors (OpenSSL, pure, empty context).
func loadVector(t testing.TB, alg string) (pub, msg, sig []byte) {
	t.Helper()
	raw, err := os.ReadFile("../../spec/vectors/sigverify/vector-" + alg + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ Alg, Tool, Pub, Msg, Sig string }
	if err := json.Unmarshal(raw, &v); err != nil || v.Alg != alg || v.Tool == "" {
		t.Fatalf("%s: %v %q", alg, err, v.Alg)
	}
	dec := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return dec(v.Pub), dec(v.Msg), dec(v.Sig)
}

func TestRegistry(t *testing.T) {
	if got, want := Algs(), []string{Ed25519, MLDSA65, MLDSA87, SLHDSASHA2192s}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Algs() = %v", got)
	}
	for _, c := range []struct {
		alg        string
		pub, sig   int
		verifyOnly bool
	}{
		{Ed25519, 32, 64, false},
		{MLDSA87, 2592, 4627, false},
		{SLHDSASHA2192s, 48, 16224, false},
		{MLDSA65, 1952, 3309, true},
	} {
		a, ok := Lookup(c.alg)
		if !ok || a.Name != c.alg || a.PubSize != c.pub || a.SigSize != c.sig || a.VerifyOnly != c.verifyOnly {
			t.Errorf("%s: %+v", c.alg, a)
		}
		if a.Verify(nil, nil, nil) || a.Verify(make([]byte, c.pub+1), nil, make([]byte, c.sig)) || a.Verify(make([]byte, c.pub), nil, make([]byte, c.sig-1)) {
			t.Errorf("%s: wrong sizes verify", c.alg)
		}
	}
	if _, ok := Lookup("RSA"); ok {
		t.Fatal("RSA registered")
	}
}

func TestFrozenVectors(t *testing.T) {
	for _, alg := range Algs() {
		t.Run(alg, func(t *testing.T) {
			a, _ := Lookup(alg)
			pub, msg, sig := loadVector(t, alg)
			if !a.Verify(pub, msg, sig) {
				t.Fatal("vector does not verify")
			}
			for _, b := range [][]byte{pub, msg, sig} {
				b[len(b)/2] ^= 1
				if a.Verify(pub, msg, sig) {
					t.Fatal("bit flip verifies")
				}
				b[len(b)/2] ^= 1
			}
		})
	}
}

func TestVerifyAll(t *testing.T) {
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ml, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("edgewire-issuer-cert body")
	mlSig, err := ml.Sign(nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	slhPub, slhMsg, slhSig := loadVector(t, SLHDSASHA2192s)
	keys := []Key{{Ed25519, edPub}, {MLDSA87, ml.PublicKey().Bytes()}}
	good := []Sig{{Ed25519, "r", ed25519.Sign(edPriv, msg)}, {MLDSA87, "r", mlSig}}
	noise := []Sig{{"RSA", "r", []byte{1}}, {Ed25519, "other", good[0].Sig}, {MLDSA87, "r", mlSig[:10]}}

	for name, tc := range map[string]struct {
		keys []Key
		kid  string
		msg  []byte
		sigs []Sig
		want error
	}{
		"all keys signed":         {keys, "r", msg, good, nil},
		"order and noise ignored": {keys, "r", msg, append(append([]Sig{}, noise...), good[1], good[0]), nil},
		"slh-dsa frozen vector":   {[]Key{{SLHDSASHA2192s, slhPub}}, "r", slhMsg, []Sig{{SLHDSASHA2192s, "r", slhSig}}, nil},
		"ratchet: one missing":    {keys, "r", msg, good[:1], ErrMissing},
		"wrong kid":               {keys, "other", msg, good, ErrMissing},
		"other message":           {keys, "r", []byte("x"), good, ErrMissing},
		"no keys":                 {nil, "r", msg, good, ErrMissing},
		"unknown key alg":         {append([]Key{{"RSA", []byte{1}}}, keys...), "r", msg, good, ErrMissing},
		"too many sigs":           {keys, "r", msg, append(append(make([]Sig, 0, 17), good...), make([]Sig, 15)...), ErrTooManySigs},
		"exactly MaxSigs":         {keys, "r", msg, append(append(make([]Sig, 0, 16), good...), make([]Sig, 14)...), nil},
	} {
		if err := VerifyAll(tc.keys, tc.kid, tc.msg, tc.sigs); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v want %v", name, err, tc.want)
		}
	}
}
