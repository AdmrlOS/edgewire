// Copied unchanged from github.com/qdynamicsco/admrl-core sigverify/slhdsa at
// commit a615306, with testdata/ (NIST ACVP cases and their extraction script).

package slhdsa

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type acvpCase struct {
	TcID       int    `json:"tcId"`
	Interface  string `json:"interface"`
	PK         string `json:"pk"`
	Message    string `json:"message"`
	Context    string `json:"context"`
	Signature  string `json:"signature"`
	TestPassed bool   `json:"testPassed"`
	Reason     string `json:"reason"`
}

func loadACVP(t testing.TB) []acvpCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/acvp-sigver-sha2-192s.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []acvpCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f.Cases
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSizes(t *testing.T) {
	if PublicKeySize != 48 || SignatureSize != 16224 {
		t.Fatalf("sizes %d %d", PublicKeySize, SignatureSize)
	}
}

func TestACVP(t *testing.T) {
	cases := loadACVP(t)
	if len(cases) < 10 {
		t.Fatalf("%d cases", len(cases))
	}
	var valid int
	for _, c := range cases {
		pk, msg, ctx, sig := unhex(t, c.PK), unhex(t, c.Message), unhex(t, c.Context), unhex(t, c.Signature)
		var got bool
		switch c.Interface {
		case "internal":
			got = verifyInternal(pk, sig, msg)
		case "external":
			got = verifyContext(pk, msg, ctx, sig)
			if len(ctx) == 0 && Verify(pk, msg, sig) != got {
				t.Errorf("tc %d: Verify and verifyContext disagree", c.TcID)
			}
		default:
			t.Fatalf("tc %d: interface %q", c.TcID, c.Interface)
		}
		if got != c.TestPassed {
			t.Errorf("tc %d (%s, %s): got %v want %v", c.TcID, c.Interface, c.Reason, got, c.TestPassed)
		}
		if c.TestPassed {
			valid++
		}
	}
	if valid == 0 {
		t.Fatal("no valid case")
	}
}

func TestVerifyRejectsBitFlips(t *testing.T) {
	for _, c := range loadACVP(t) {
		if !c.TestPassed || c.Interface != "internal" {
			continue
		}
		pk, msg, sig := unhex(t, c.PK), unhex(t, c.Message), unhex(t, c.Signature)
		// One flip in each part: R, FORS, every hypertree layer, the key and message.
		offsets := []int{0, n + 5, n + forsSigSize - 1}
		for j := range d {
			offsets = append(offsets, n+forsSigSize+j*xmssSigSize+3)
		}
		for _, off := range offsets {
			bad := append([]byte(nil), sig...)
			bad[off] ^= 1
			if verifyInternal(pk, bad, msg) {
				t.Errorf("tc %d: sig flip at %d verifies", c.TcID, off)
			}
		}
		for _, off := range []int{0, n} {
			bad := append([]byte(nil), pk...)
			bad[off] ^= 0x80
			if verifyInternal(bad, sig, msg) {
				t.Errorf("tc %d: pk flip at %d verifies", c.TcID, off)
			}
		}
		badMsg := append([]byte(nil), msg...)
		badMsg[len(badMsg)-1] ^= 1
		if verifyInternal(pk, sig, badMsg) {
			t.Errorf("tc %d: msg flip verifies", c.TcID)
		}
		if verifyInternal(pk, sig[:len(sig)-1], msg) || verifyInternal(pk[:len(pk)-1], sig, msg) || verifyInternal(pk, append(sig, 0), msg) {
			t.Errorf("tc %d: wrong size verifies", c.TcID)
		}
	}
	if verifyContext(make([]byte, PublicKeySize), nil, make([]byte, 256), make([]byte, SignatureSize)) {
		t.Fatal("context over 255 bytes verifies")
	}
}

func FuzzVerify(f *testing.F) {
	for _, c := range loadACVP(f)[:4] {
		f.Add(unhex(f, c.PK), unhex(f, c.Message), unhex(f, c.Signature))
	}
	f.Add([]byte{}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, pk, msg, sig []byte) {
		Verify(pk, msg, sig)
		// Exercise the full path with arbitrary bytes of the right sizes.
		var p [PublicKeySize]byte
		s := make([]byte, SignatureSize)
		copy(p[:], pk)
		copy(s, sig)
		Verify(p[:], msg, s)
	})
}

func BenchmarkVerify(b *testing.B) {
	for _, c := range loadACVP(b) {
		if c.TestPassed && c.Interface == "internal" {
			pk, msg, sig := unhex(b, c.PK), unhex(b, c.Message), unhex(b, c.Signature)
			b.ResetTimer()
			for range b.N {
				if !verifyInternal(pk, sig, msg) {
					b.Fatal("verify failed")
				}
			}
			return
		}
	}
}
