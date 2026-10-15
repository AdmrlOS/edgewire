package meter

import (
	"bytes"
	"encoding/json"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/identity"
)

func TestDeltasAndFinal(t *testing.T) {
	var n atomic.Uint64
	var mu sync.Mutex
	var recs []UsageRecord
	e := Start(Config{SID: "ew_0123456789abcdef0123", Org: "o", Dev: "d", Interval: 50 * time.Millisecond,
		Source: func() []Count {
			return []Count{{Kind: "direct", Dir: "tx", N: n.Load()}, {Kind: "nats", Dir: "rx", N: 5}}
		},
		Emit: func(r UsageRecord) { mu.Lock(); recs = append(recs, r); mu.Unlock() }})
	n.Store(100)
	time.Sleep(120 * time.Millisecond)
	n.Store(250)
	e.Stop()
	e.Stop() // idempotent
	mu.Lock()
	defer mu.Unlock()
	if len(recs) < 2 || !recs[len(recs)-1].Final {
		t.Fatalf("%+v", recs)
	}
	var tx, rx uint64
	for i, r := range recs {
		if r.Seq != uint64(i) || (i < len(recs)-1 && r.Final) {
			t.Fatalf("record %d: %+v", i, r)
		}
		for _, c := range r.Bytes {
			if c.Kind == "direct" {
				tx += c.N
			} else {
				rx += c.N
			}
		}
	}
	if tx != 250 || rx != 5 {
		t.Fatalf("sum of deltas: tx=%d rx=%d, want 250/5", tx, rx)
	}
}

func TestMsgID(t *testing.T) {
	r := UsageRecord{SID: "ew_0123456789abcdef0123", Seq: 0}
	if r.MsgID() != "ew_0123456789abcdef0123:0" {
		t.Fatal(r.MsgID())
	}
	r.Seq = 1234567890
	if r.MsgID() != "ew_0123456789abcdef0123:1234567890" {
		t.Fatal(r.MsgID())
	}
}

func TestUsageRecordJSON(t *testing.T) {
	in := UsageRecord{SID: "ew_00000000000000000000", Org: "o", Dev: "d", Seq: 3, WindowStart: 10, WindowEnd: 70,
		Bytes: []Count{{Kind: "relay_udp", Dir: "tx", N: 5}, {Kind: "nats", Dir: "rx", N: 7}}, Final: true}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"sid":"ew_00000000000000000000","org":"o","dev":"d","seq":3,"window_start":10,"window_end":70,"bytes":[{"kind":"relay_udp","dir":"tx","n":5},{"kind":"nats","dir":"rx","n":7}],"final":true}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
	var out UsageRecord
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("%+v != %+v", out, in)
	}
}

func testKey(t *testing.T, b byte) *identity.Keypair {
	t.Helper()
	k, err := identity.FromSeeds(bytes.Repeat([]byte{b}, 32), bytes.Repeat([]byte{b + 1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sampleRecord() UsageRecord {
	return UsageRecord{SID: "ew_00112233445566778899", Org: "o", Dev: "d", Seq: 3, WindowStart: 10, WindowEnd: 70,
		Bytes: []Count{{Kind: "direct", Dir: "tx", N: 1000}}, Final: true}
}

// L6: signature round trip, tamper detection, wrong key, JSON round trip.
func TestSignVerify(t *testing.T) {
	k, other := testKey(t, 1), testKey(t, 9)
	r := sampleRecord()
	if err := Verify(k.Public(), r); err == nil {
		t.Fatal("unsigned record verified")
	}
	if err := Sign(k, &r); err != nil {
		t.Fatal(err)
	}
	if err := Verify(k.Public(), r); err != nil {
		t.Fatal(err)
	}
	if err := Verify(other.Public(), r); err == nil {
		t.Fatal("verified under the wrong key")
	}
	for name, mut := range map[string]func(*UsageRecord){
		"org":   func(r *UsageRecord) { r.Org = "other" },
		"dev":   func(r *UsageRecord) { r.Dev = "other" },
		"seq":   func(r *UsageRecord) { r.Seq++ },
		"bytes": func(r *UsageRecord) { r.Bytes[0].N++ },
		"kind":  func(r *UsageRecord) { r.Bytes[0].Kind = "nats" },
		"final": func(r *UsageRecord) { r.Final = false },
		"end":   func(r *UsageRecord) { r.WindowEnd++ },
	} {
		c := r
		c.Bytes = append([]Count(nil), r.Bytes...)
		mut(&c)
		if err := Verify(k.Public(), c); err == nil {
			t.Errorf("tampered %s verified", name)
		}
	}
	// The signature survives the JSON wire format.
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var back UsageRecord
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if err := Verify(k.Public(), back); err != nil {
		t.Fatalf("after JSON round trip: %v", err)
	}
	// nil and empty bytes sign identically.
	e1, e2 := sampleRecord(), sampleRecord()
	e1.Bytes, e2.Bytes = nil, []Count{}
	m1, _ := e1.SigningBytes()
	m2, _ := e2.SigningBytes()
	if !bytes.Equal(m1, m2) {
		t.Fatal("nil vs empty bytes change the signed message")
	}
}

// The signed message layout is pinned so the ingestor can verify
// independently: Domain || CBOR map in canonical key order.
func TestSigningBytesVector(t *testing.T) {
	r := UsageRecord{SID: "s", Org: "o", Dev: "d", Seq: 1, WindowStart: 2, WindowEnd: 3, Bytes: []Count{}, Final: false}
	got, err := r.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	// a8 map(8): "n" keys sorted by length then bytewise (RFC 8949 4.2.1):
	// dev org seq sid bytes final window_end window_start
	want := "edgewire-usage-v1" + string([]byte{0xa8}) +
		"\x63dev\x61d" + "\x63org\x61o" + "\x63seq\x01" + "\x63sid\x61s" +
		"\x65bytes\x80" + "\x65final\xf4" + "\x6awindow_end\x03" + "\x6cwindow_start\x02"
	if string(got) != want {
		t.Fatalf("got  %x\nwant %x", got, want)
	}
}

func TestEmitterSignsWhenKeyed(t *testing.T) {
	k := testKey(t, 3)
	var mu sync.Mutex
	var recs []UsageRecord
	e := Start(Config{SID: "ew_00112233445566778899", Org: "o", Dev: "d", Interval: time.Hour, Key: k,
		Source: func() []Count { return []Count{{Kind: "direct", Dir: "tx", N: 5}} },
		Emit:   func(r UsageRecord) { mu.Lock(); recs = append(recs, r); mu.Unlock() }})
	e.Stop()
	mu.Lock()
	defer mu.Unlock()
	if len(recs) != 1 || Verify(k.Public(), recs[0]) != nil {
		t.Fatalf("%+v", recs)
	}
}
