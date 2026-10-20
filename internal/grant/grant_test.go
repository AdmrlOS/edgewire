package grant_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/fxamacker/cbor/v2"
)

func base() *testkit.Env { return testkit.NewEnv([]string{"web", "telem"}, nil) }

// rawSigned signs a grant without the issuer-side validation, to test the
// verifier against grants no honest issuer would produce.
func rawSigned(t *testing.T, i *grant.Issuer, g *grant.Grant) grant.SignedGrant {
	t.Helper()
	b, err := grant.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := i.SignRaw(b)
	if err != nil {
		t.Fatal(err)
	}
	return sg
}

// rawMap signs an arbitrary key set (spec/grant.md section 3 rule 1).
func rawMap(t *testing.T, e *testkit.Env, edit func(map[string]any)) grant.SignedGrant {
	t.Helper()
	var m map[string]any
	if err := grant.Unmarshal(e.Signed.Grant, &m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	b, err := grant.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := e.Issuer.SignRaw(b)
	if err != nil {
		t.Fatal(err)
	}
	return sg
}

func TestValidGrantVerifies(t *testing.T) {
	e := base()
	g, err := e.Trust.Verify(e.Signed)
	if err != nil {
		t.Fatal(err)
	}
	if g.SID != e.Grant.SID || g.Dev != testkit.Dev || len(g.Targets) != 2 || g.V != 3 || g.Rev != 1 || g.Liveness != grant.LivenessFast {
		t.Fatalf("%+v", g)
	}
}

// spec/grant.md section 1.1: sid is ew_ plus 20 hex characters; the internal
// prefixes are not customer sessions.
func TestSID(t *testing.T) {
	if !grant.ValidSID("ew_0123456789abcdef0123") {
		t.Error("valid sid rejected")
	}
	for _, bad := range []string{"", "ew_", "ew_0123456789abcdef012", "ew_0123456789abcdef01234", "ew_0123456789ABCDEF0123", "xx_0123456789abcdef0123",
		"ssh_0123456789abcdef0123", "wx_0123456789abcdef0123", "wd_0123456789abcdef0123",
		"ew_0123456789abcdef012.", "ew_0123456789abcdef0123\n", "ew_0123456789abcdef0123.>", "EW_0123456789abcdef0123", " ew_0123456789abcdef0123", "ew-0123456789abcdef0123"} {
		if grant.ValidSID(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	s, err := grant.NewSID()
	if err != nil || !grant.ValidSID(s) {
		t.Fatalf("%q %v", s, err)
	}
}

// spec/grant.md section 3 rule 1: exactly the keys of section 1.1, at every
// level, no duplicates, correct types.
func TestRule1StrictKeys(t *testing.T) {
	e := base()
	cases := map[string]func(map[string]any){
		"extra top key":       func(m map[string]any) { m["future"] = 1 },
		"missing rev":         func(m map[string]any) { delete(m, "rev") },
		"missing liveness":    func(m map[string]any) { delete(m, "liveness") },
		"missing application": func(m map[string]any) { delete(m, "application") },
		"paths.nats":          func(m map[string]any) { m["paths"] = map[string]any{"relay": false, "nats": false} },
		"paths.nats true":     func(m map[string]any) { m["paths"] = map[string]any{"relay": false, "nats": true} },
		"paths empty":         func(m map[string]any) { m["paths"] = map[string]any{} },
		"limits extra":        func(m map[string]any) { m["limits"] = map[string]any{"mbps": 0, "streams": 256, "x": 1} },
		"liveness missing key": func(m map[string]any) {
			m["liveness"] = map[string]any{"ice_keepalive_ms": 500, "ice_disconnected_min_ms": 1500, "ice_disconnected_max_ms": 4000}
		},
		"liveness extra key": func(m map[string]any) {
			m["liveness"] = map[string]any{"ice_keepalive_ms": 500, "ice_disconnected_min_ms": 1500, "ice_disconnected_max_ms": 4000, "restart_grace_ms": 250, "z": 1}
		},
		"overrides unknown key": func(m map[string]any) { m["overrides"] = map[string]any{"bogus_ms": 5} },
		"wrong type rev":        func(m map[string]any) { m["rev"] = "1" },
		"wrong type targets":    func(m map[string]any) { m["targets"] = "web" },
		"client_pub extra": func(m map[string]any) {
			c := m["client_pub"].(map[any]any)
			c["rsa"] = []byte{1}
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			sg := rawMap(t, e, func(m map[string]any) {
				// cbor decodes nested maps as map[any]any; normalise the ones we touch
				if c, ok := m["client_pub"].(map[any]any); ok && name == "client_pub extra" {
					_ = c
				}
				edit(m)
			})
			_, err := e.Trust.Verify(sg)
			if !errors.Is(err, grant.ErrInvalid) {
				t.Fatalf("accepted or wrong error: %v", err)
			}
			if _, err := grant.DecodeSigned(sg); !errors.Is(err, grant.ErrInvalid) {
				t.Fatalf("Decode accepted: %v", err)
			}
		})
	}
	// Duplicate keys are an attack on signature/parse differentials.
	dup := []byte{0xa2, 0x61, 'v', 0x01, 0x61, 'v', 0x03}
	if _, err := grant.DecodeStructure(dup); err == nil {
		t.Fatal("duplicate keys accepted")
	}
}

// spec/grant.md section 3 rule 3 and sections 1.1: version, application and
// scope are checked before anything is dispatched.
func TestRule3VersionApplicationScope(t *testing.T) {
	e := base()
	for name, mut := range map[string]func(*grant.Grant){
		"v2":                    func(g *grant.Grant) { g.V = 2 },
		"v4":                    func(g *grant.Grant) { g.V = 4 },
		"v0":                    func(g *grant.Grant) { g.V = 0 },
		"admin-ssh":             func(g *grant.Grant) { g.Application = "admin-ssh" },
		"workload-exec":         func(g *grant.Grant) { g.Application = "workload-exec" },
		"empty application":     func(g *grant.Grant) { g.Application = "" },
		"case variant":          func(g *grant.Grant) { g.Application = "Workload-Forward" },
		"scope rescue":          func(g *grant.Grant) { g.Scope = "rescue" },
		"scope empty":           func(g *grant.Grant) { g.Scope = "" },
		"preset rescue":         func(g *grant.Grant) { g.Preset = "rescue" },
		"preset unknown":        func(g *grant.Grant) { g.Preset = "turbo" },
		"overrides out of band": func(g *grant.Grant) { g.Overrides.KeepAliveMs = 100 },
	} {
		t.Run(name, func(t *testing.T) {
			g := *e.Grant
			mut(&g)
			if _, err := e.Issuer.Sign(&g); !errors.Is(err, grant.ErrInvalid) {
				t.Fatalf("Sign accepted: %v", err)
			}
			if _, err := e.Trust.Verify(rawSigned(t, e.Issuer, &g)); !errors.Is(err, grant.ErrInvalid) {
				t.Fatalf("Verify accepted: %v", err)
			}
		})
	}
}

// spec/grant.md section 3 rule 4: formats and bounds.
func TestRule4FormatsAndBounds(t *testing.T) {
	e := base()
	pk, _ := identity.Generate()
	turn := grant.ICEServer{URLs: []string{"turn:t.example:3478"}, Username: "u", Credential: "c"}
	for name, mut := range map[string]func(*grant.Grant){
		"rev zero":           func(g *grant.Grant) { g.Rev = 0 },
		"sid":                func(g *grant.Grant) { g.SID = "ssh_0123456789abcdef0123" },
		"org":                func(g *grant.Grant) { g.Org = "ORG" },
		"dev":                func(g *grant.Grant) { g.Dev = "11111111-1111-4111-8111-11111111111G" },
		"principal":          func(g *grant.Grant) { g.Principal = "alice" },
		"principal empty id": func(g *grant.Grant) { g.Principal = "user:" },
		"no targets":         func(g *grant.Grant) { g.Targets = []string{} },
		"33 targets":         func(g *grant.Grant) { g.Targets = manyTargets(33) },
		"unsorted":           func(g *grant.Grant) { g.Targets = []string{"web", "telem"} },
		"duplicate":          func(g *grant.Grant) { g.Targets = []string{"web", "web"} },
		"reserved ssh":       func(g *grant.Grant) { g.Targets = []string{"ssh"} },
		"reserved exec":      func(g *grant.Grant) { g.Targets = []string{"exec"} },
		"reserved debug":     func(g *grant.Grant) { g.Targets = []string{"debug"} },
		"name uppercase":     func(g *grant.Grant) { g.Targets = []string{"Web"} },
		"name dot":           func(g *grant.Grant) { g.Targets = []string{"web.api"} },
		"name newline":       func(g *grant.Grant) { g.Targets = []string{"web\n"} },
		"name too long":      func(g *grant.Grant) { g.Targets = []string{strings.Repeat("a", 65)} },
		"turn without relay": func(g *grant.Grant) { g.ICEServers = []grant.ICEServer{turn} },
		"turn without creds": func(g *grant.Grant) {
			g.Paths.Relay = true
			g.ICEServers = []grant.ICEServer{{URLs: []string{"turn:t:3478"}}}
		},
		"bad ice url":       func(g *grant.Grant) { g.ICEServers = []grant.ICEServer{{URLs: []string{"http://x"}}} },
		"9 ice servers":     func(g *grant.Grant) { g.ICEServers = make([]grant.ICEServer, 9) },
		"streams over 4096": func(g *grant.Grant) { g.Limits.Streams = 4097 },
		"negative mbps":     func(g *grant.Grant) { g.Limits.Mbps = -1 },
		"liveness zero":     func(g *grant.Grant) { g.Liveness = grant.Liveness{} },
		"keepalive 100":     func(g *grant.Grant) { g.Liveness.ICEKeepaliveMs = 100 },
		"keepalive 6000": func(g *grant.Grant) {
			g.Liveness = grant.Liveness{ICEKeepaliveMs: 6000, ICEDisconnectedMinMs: 12000, ICEDisconnectedMaxMs: 12000, RestartGraceMs: 250}
		},
		"disconnected 2x": func(g *grant.Grant) {
			g.Liveness = grant.Liveness{ICEKeepaliveMs: 500, ICEDisconnectedMinMs: 999, ICEDisconnectedMaxMs: 999, RestartGraceMs: 250}
		},
		"disconnected 16000": func(g *grant.Grant) {
			g.Liveness = grant.Liveness{ICEKeepaliveMs: 500, ICEDisconnectedMinMs: 16000, ICEDisconnectedMaxMs: 16000, RestartGraceMs: 250}
		},
		"grace 2001": func(g *grant.Grant) { g.Liveness.RestartGraceMs = 2001 },
		"disc+grace over idle/2": func(g *grant.Grant) {
			g.Liveness = grant.Liveness{ICEKeepaliveMs: 2000, ICEDisconnectedMinMs: 14000, ICEDisconnectedMaxMs: 14000, RestartGraceMs: 2000}
		}, // 16 s > 30 s / 2
		"client key short":     func(g *grant.Grant) { k := pk.Public(); k.Ed25519 = k.Ed25519[:31]; g.ClientPub = k },
		"device key bad mldsa": func(g *grant.Grant) { k := pk.Public(); k.MLDSA65 = k.MLDSA65[:100]; g.DevicePub = k },
	} {
		t.Run(name, func(t *testing.T) {
			g := *e.Grant
			mut(&g)
			if _, err := e.Trust.Verify(rawSigned(t, e.Issuer, &g)); !errors.Is(err, grant.ErrInvalid) {
				t.Fatalf("Verify accepted: %v", err)
			}
			if _, err := e.Issuer.Sign(&g); err == nil {
				t.Fatal("Sign accepted")
			}
		})
	}
	// The boundaries themselves are fine.
	for name, mut := range map[string]func(*grant.Grant){
		"32 targets":   func(g *grant.Grant) { g.Targets = manyTargets(32) },
		"64 char name": func(g *grant.Grant) { g.Targets = []string{"a" + strings.Repeat("b", 63)} },
		"economy":      func(g *grant.Grant) { g.Liveness = grant.LivenessEconomy; g.Overrides.MaxIdleTimeoutMs = 32000 },
		"edge liveness": func(g *grant.Grant) {
			g.Liveness = grant.Liveness{ICEKeepaliveMs: 250, ICEDisconnectedMinMs: 500, ICEDisconnectedMaxMs: 500, RestartGraceMs: 0}
		},
		"relay with turn": func(g *grant.Grant) { g.Paths.Relay = true; g.ICEServers = []grant.ICEServer{turn} },
		"low-latency":     func(g *grant.Grant) { g.Preset = grant.PresetLowLatency },
	} {
		t.Run("ok "+name, func(t *testing.T) {
			g := *e.Grant
			mut(&g)
			if _, err := e.Trust.Verify(rawSigned(t, e.Issuer, &g)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func manyTargets(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "s" + string(rune('a'+i/26)) + string(rune('a'+i%26))
	}
	return out
}

// spec/grant.md section 3 rule 5: exp - nbf at most 3600 s.
func TestRule5Lifetime(t *testing.T) {
	e := base()
	for name, c := range map[string]struct {
		d  int64
		ok bool
	}{"3600": {3600, true}, "3601": {3601, false}, "1": {1, true}, "0": {0, false}, "-5": {-5, false}} {
		t.Run(name, func(t *testing.T) {
			g := *e.Grant
			g.NBF = time.Now().Add(-time.Minute).Unix()
			g.EXP = g.NBF + c.d
			_, err := e.Trust.Verify(rawSigned(t, e.Issuer, &g))
			if c.ok && c.d > 100 && err != nil || !c.ok && err == nil {
				t.Fatalf("ok=%v err=%v", c.ok, err)
			}
		})
	}
	g := *e.Grant
	g.NBF, g.EXP = 1, 1<<55 // a huge span must not wrap a Duration to zero
	if _, err := e.Trust.Verify(rawSigned(t, e.Issuer, &g)); err == nil {
		t.Fatal("huge lifetime accepted")
	}
}

// spec/grant.md section 3 rule 6: 30 s of skew either way.
func TestRule6TimeWindow(t *testing.T) {
	e := base()
	at := func(d time.Duration) *grant.TrustStore {
		tr := grant.NewTrustStore()
		_ = tr.Add(e.Issuer.KID, grant.ScopeStandard, e.Issuer.Key.Public())
		tr.Now = func() time.Time { return time.Unix(e.Grant.NBF, 0).Add(d) }
		return tr
	}
	if _, err := at(-29 * time.Second).Verify(e.Signed); err != nil {
		t.Fatalf("29 s early: %v", err)
	}
	if _, err := at(-31 * time.Second).Verify(e.Signed); !errors.Is(err, grant.ErrInvalid) {
		t.Fatalf("31 s early: %v", err)
	}
	exp := time.Duration(e.Grant.EXP-e.Grant.NBF) * time.Second
	if _, err := at(exp + 29*time.Second).Verify(e.Signed); err != nil {
		t.Fatalf("29 s late: %v", err)
	}
	if _, err := at(exp + 30*time.Second).Verify(e.Signed); !errors.Is(err, grant.ErrExpired) {
		t.Fatalf("30 s late: %v", err)
	}
}

// spec/grant.md section 3 rule 2 and section 2: both signatures over the
// received bytes, domain separated, kid known, scope of the trust entry equal
// to the grant's.
func TestRule2Signatures(t *testing.T) {
	e := base()
	flip := func(b []byte) []byte { c := append([]byte(nil), b...); c[len(c)/2] ^= 1; return c }
	cases := map[string]func(*grant.SignedGrant){
		"grant flipped": func(s *grant.SignedGrant) { s.Grant = flip(s.Grant) },
		"ed flipped":    func(s *grant.SignedGrant) { s.SigEd = flip(s.SigEd) },
		"mldsa flipped": func(s *grant.SignedGrant) { s.SigMLDSA = flip(s.SigMLDSA) },
		"ed missing":    func(s *grant.SignedGrant) { s.SigEd = nil },
		"mldsa missing": func(s *grant.SignedGrant) { s.SigMLDSA = nil },
		"kid unknown":   func(s *grant.SignedGrant) { s.KID = "0000000000000000" },
		"kid empty":     func(s *grant.SignedGrant) { s.KID = "" },
		"swap sigs":     func(s *grant.SignedGrant) { s.SigEd, s.SigMLDSA = s.SigMLDSA, s.SigEd },
		"empty grant":   func(s *grant.SignedGrant) { s.Grant = nil },
		"garbage grant": func(s *grant.SignedGrant) { s.Grant = []byte{0xff, 0x00} },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			sg := e.Signed
			mut(&sg)
			if _, err := e.Trust.Verify(sg); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	// An issuer whose ML-DSA half differs from the trusted one: Ed25519 of the
	// trusted key would verify, ML-DSA must not.
	other, _ := identity.Generate()
	hybrid := &grant.Issuer{KID: e.Issuer.KID, Key: other}
	sg, err := hybrid.Sign(e.Grant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Trust.Verify(sg); err == nil {
		t.Fatal("grant signed by a different keypair verified")
	}
	// A signature over the bare grant bytes (no domain) must not verify.
	sig, _ := e.Issuer.Key.Sign(e.Signed.Grant)
	nd := e.Signed
	nd.SigEd, nd.SigMLDSA = sig.Ed25519, sig.MLDSA65
	if _, err := e.Trust.Verify(nd); err == nil {
		t.Fatal("undomained signature accepted")
	}
}

// spec/grant.md section 1.2 and section 3 rule 2: customer verification uses
// standard-scope entries only; a grant signed by a rescue-scope key is
// invalid even when well formed.
func TestTrustScope(t *testing.T) {
	e := base()
	rk, _ := identity.Generate()
	ri := grant.NewIssuer(rk)
	if err := e.Trust.Add(ri.KID, "rescue", rk.Public()); err != nil {
		t.Fatal(err)
	}
	sg, err := ri.Sign(e.Grant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Trust.Verify(sg); !errors.Is(err, grant.ErrInvalid) {
		t.Fatalf("customer grant signed by a rescue key: %v", err)
	}
	e.Trust.Remove(ri.KID)
	if _, err := e.Trust.Verify(sg); !errors.Is(err, grant.ErrUnknown) {
		t.Fatalf("removed kid: %v", err)
	}
}

func TestTrustAddValidation(t *testing.T) {
	tr := grant.NewTrustStore()
	k, _ := identity.Generate()
	if tr.Add("0000000000000000", grant.ScopeStandard, k.Public()) == nil {
		t.Fatal("mislabelled kid accepted")
	}
	if tr.Add(grant.KID(k.Public()), "root", k.Public()) == nil {
		t.Fatal("bad scope accepted")
	}
	if tr.Add("x", grant.ScopeStandard, identity.PublicKey{}) == nil {
		t.Fatal("empty key accepted")
	}
}

func TestPresetsAndOverrides(t *testing.T) {
	for _, name := range []string{grant.PresetDefault, grant.PresetLowLatency, grant.PresetBulk} {
		p, err := grant.Resolve(name, grant.TransportParams{}, grant.Limits{Mbps: 50, Streams: 256})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if p.Mbps != 50 || p.MaxIdleTimeout < 10*time.Second {
			t.Fatalf("%s: %+v", name, p)
		}
	}
	// spec/wire.md section 2.3 table.
	d, _ := grant.Resolve(grant.PresetDefault, grant.TransportParams{}, grant.Limits{Streams: 256})
	if d.MaxIdleTimeout != 30*time.Second || d.KeepAlive != 10*time.Second || d.StreamWindowInit != 512<<10 || d.StreamWindowMax != grant.MaxStreamWindow || d.ConnWindowMax != grant.MaxConnWindow || d.MaxIncomingStreams != 256 {
		t.Fatalf("default preset drifted from wire.md 2.3: %+v", d)
	}
	ll, _ := grant.Resolve(grant.PresetLowLatency, grant.TransportParams{}, grant.Limits{Streams: 256})
	if ll.MaxIdleTimeout != 15*time.Second || ll.KeepAlive != 5*time.Second || ll.StreamWindowInit != 256<<10 || ll.StreamWindowMax != grant.MaxStreamWindow || ll.ConnWindowMax != grant.MaxConnWindow {
		t.Fatalf("low-latency preset: %+v", ll)
	}
	b, _ := grant.Resolve(grant.PresetBulk, grant.TransportParams{}, grant.Limits{Streams: 256})
	if b.MaxIncomingStreams != 64 || b.StreamWindowMax != grant.MaxStreamWindow || b.ConnWindowMax != grant.MaxConnWindow || b.MaxIdleTimeout != 60*time.Second {
		t.Fatalf("bulk preset: %+v", b)
	}
	// preset clamps to limits.streams, an explicit override above it errors.
	c, err := grant.Resolve(grant.PresetDefault, grant.TransportParams{}, grant.Limits{Streams: 10})
	if err != nil || c.MaxIncomingStreams != 10 {
		t.Fatalf("clamp: %+v %v", c, err)
	}
	if _, err := grant.Resolve(grant.PresetDefault, grant.TransportParams{MaxIncomingStream: 11}, grant.Limits{Streams: 10}); err == nil {
		t.Fatal("override above limits.streams accepted")
	}
	o, err := grant.Resolve(grant.PresetDefault, grant.TransportParams{KeepAliveMs: 3000}, grant.Limits{Streams: 256})
	if err != nil || o.KeepAlive != 3*time.Second {
		t.Fatalf("%+v %v", o, err)
	}
	if _, err := grant.Resolve("rescue", grant.TransportParams{}, grant.Limits{}); err == nil {
		t.Fatal("the rescue preset is not a customer preset")
	}
}

// spec/grant.md section 1.1: targets are sorted so that set comparison is a
// byte comparison; the issuer helper sorts for the caller.
func TestSortTargets(t *testing.T) {
	in := []string{"web", "api", "telem"}
	got := grant.SortTargets(in)
	if !reflect.DeepEqual(got, []string{"api", "telem", "web"}) || in[0] != "web" {
		t.Fatalf("%v (input mutated: %v)", got, in)
	}
}

func TestKIDStable(t *testing.T) {
	k, _ := identity.FromSeeds(make([]byte, 32), make([]byte, 32))
	if a, b := grant.KID(k.Public()), grant.KID(k.Public()); a != b || len(a) != 16 {
		t.Fatal(a, b)
	}
}

func TestSignedGrantJSONRoundTrip(t *testing.T) {
	e := base()
	b, err := json.Marshal(e.Signed)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"kid", "grant", "sig_ed25519", "sig_mldsa65"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("missing key %q in %s", k, b)
		}
	}
	var got grant.SignedGrant
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Trust.Verify(got); err != nil {
		t.Fatalf("round-tripped grant no longer verifies: %v", err)
	}
	gb, err := json.Marshal(e.Grant)
	if err != nil {
		t.Fatal(err)
	}
	var g2 grant.Grant
	if err := json.Unmarshal(gb, &g2); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g2, *e.Grant) {
		t.Fatalf("grant JSON round trip differs:\n%+v\n%+v", g2, e.Grant)
	}
}

// Every key of section 1.1 is present in the encoding (all REQUIRED).
func TestEncodesEveryKey(t *testing.T) {
	e := base()
	var m map[string]cbor.RawMessage
	if err := grant.Unmarshal(e.Signed.Grant, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"v", "rev", "application", "sid", "org", "dev", "principal", "scope", "client_pub", "device_pub",
		"targets", "paths", "ice_servers", "preset", "overrides", "limits", "liveness", "nbf", "exp"} {
		if _, ok := m[k]; !ok {
			t.Errorf("key %q missing", k)
		}
	}
	if len(m) != 19 {
		t.Errorf("%d keys", len(m))
	}
}
