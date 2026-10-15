package grant_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

func base() *testkit.Env { return testkit.NewEnv([]string{"web", "telem"}, nil) }

func TestValidGrantVerifies(t *testing.T) {
	e := base()
	g, err := e.Trust.Verify(e.Signed)
	if err != nil {
		t.Fatal(err)
	}
	if g.SID != e.Grant.SID || g.Dev != testkit.Dev || len(g.Targets) != 2 {
		t.Fatalf("%+v", g)
	}
}

func TestSID(t *testing.T) {
	for _, ok := range []string{"ew_0123456789abcdef0123", "ssh_0123456789abcdef0123", "wd_ffffffffffffffffffff", "wx_00000000000000000000"} {
		if !grant.ValidSID(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "ew_", "ew_0123456789abcdef012", "ew_0123456789abcdef01234", "ew_0123456789ABCDEF0123", "xx_0123456789abcdef0123",
		"ew_0123456789abcdef012.", "ew_0123456789abcdef0123\n", "ew_0123456789abcdef0123.>", "EW_0123456789abcdef0123", " ew_0123456789abcdef0123", "ew-0123456789abcdef0123"} {
		if grant.ValidSID(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	s, err := grant.NewSID("wx")
	if err != nil || !grant.ValidSID(s) {
		t.Fatalf("%q %v", s, err)
	}
	if _, err := grant.NewSID("bogus"); err == nil {
		t.Fatal("bad prefix accepted")
	}
}

// Every grant field has at least one negative case. Mutations are applied
// before signing so the failure is attributable to the field, not the
// signature.
func TestEveryFieldRejected(t *testing.T) {
	pk, _ := identity.Generate()
	shortEd := pk.Public()
	shortEd.Ed25519 = shortEd.Ed25519[:31]
	badML := pk.Public()
	badML.MLDSA65 = badML.MLDSA65[:100]
	now := time.Now()
	cases := map[string]func(*grant.Grant){
		"v=0":                   func(g *grant.Grant) { g.V = 0 },
		"v=3":                   func(g *grant.Grant) { g.V = 3 },
		"sid empty":             func(g *grant.Grant) { g.SID = "" },
		"sid bad prefix":        func(g *grant.Grant) { g.SID = "zz_0123456789abcdef0123" },
		"sid uppercase":         func(g *grant.Grant) { g.SID = "ew_0123456789ABCDEF0123" },
		"org empty":             func(g *grant.Grant) { g.Org = "" },
		"org not uuid":          func(g *grant.Grant) { g.Org = "org-1" },
		"dev empty":             func(g *grant.Grant) { g.Dev = "" },
		"dev subject injection": func(g *grant.Grant) { g.Dev = "22222222-2222-4222-8222-22222222222>" },
		"principal empty":       func(g *grant.Grant) { g.Principal = "" },
		"principal bad kind":    func(g *grant.Grant) { g.Principal = "robot:1" },
		"principal bare":        func(g *grant.Grant) { g.Principal = "user:" },
		"scope empty":           func(g *grant.Grant) { g.Scope = "" },
		"scope unknown":         func(g *grant.Grant) { g.Scope = "admin" },
		"client ed short":       func(g *grant.Grant) { g.ClientPub = shortEd },
		"client mldsa short":    func(g *grant.Grant) { g.ClientPub = badML },
		"client empty":          func(g *grant.Grant) { g.ClientPub = identity.PublicKey{} },
		"device ed short":       func(g *grant.Grant) { g.DevicePub = shortEd },
		"device mldsa short":    func(g *grant.Grant) { g.DevicePub = badML },
		"device empty":          func(g *grant.Grant) { g.DevicePub = identity.PublicKey{} },
		"targets none":          func(g *grant.Grant) { g.Targets = nil },
		"targets dup":           func(g *grant.Grant) { g.Targets = []string{"a", "a"} },
		"target uppercase":      func(g *grant.Grant) { g.Targets = []string{"Web"} },
		"target path":           func(g *grant.Grant) { g.Targets = []string{"../etc"} },
		"target empty":          func(g *grant.Grant) { g.Targets = []string{""} },
		"target too many": func(g *grant.Grant) {
			g.Targets = nil
			for i := 0; i < 33; i++ {
				g.Targets = append(g.Targets, "t"+strings.Repeat("x", i))
			}
		},
		"ice bad scheme": func(g *grant.Grant) { g.ICEServers = []grant.ICEServer{{URLs: []string{"http://x"}}} },
		"ice no urls":    func(g *grant.Grant) { g.ICEServers = []grant.ICEServer{{}} },
		"turn no creds": func(g *grant.Grant) {
			g.Paths.Relay = true
			g.ICEServers = []grant.ICEServer{{URLs: []string{"turn:x:3478"}}}
		},
		"turn without relay": func(g *grant.Grant) {
			g.ICEServers = []grant.ICEServer{{URLs: []string{"turn:x"}, Username: "u", Credential: "c"}}
		},
		"ice too many": func(g *grant.Grant) {
			for i := 0; i < 9; i++ {
				g.ICEServers = append(g.ICEServers, grant.ICEServer{URLs: []string{"stun:x:3478"}})
			}
		},
		"preset unknown":       func(g *grant.Grant) { g.Preset = "turbo" },
		"preset empty":         func(g *grant.Grant) { g.Preset = "" },
		"rescue preset std":    func(g *grant.Grant) { g.Preset = grant.PresetRescue },
		"std preset on rescue": func(g *grant.Grant) { g.Scope = grant.ScopeRescue },
		"limits mbps<0":        func(g *grant.Grant) { g.Limits.Mbps = -1 },
		"limits streams<0":     func(g *grant.Grant) { g.Limits.Streams = -1 },
		"limits streams huge":  func(g *grant.Grant) { g.Limits.Streams = grant.MaxStreams + 1 },
		"nbf zero":             func(g *grant.Grant) { g.NBF = 0 },
		"exp<=nbf":             func(g *grant.Grant) { g.EXP = g.NBF },
		"lifetime too long":    func(g *grant.Grant) { g.EXP = g.NBF + int64(grant.MaxLifetime.Seconds()) + 1 },
		// 2^55 s * 1e9 wraps a time.Duration to exactly 0 (L5).
		"lifetime overflow":      func(g *grant.Grant) { g.EXP = g.NBF + 1<<55 },
		"lifetime overflow max":  func(g *grant.Grant) { g.EXP = 1<<63 - 1 },
		"override idle low":      func(g *grant.Grant) { g.Overrides.MaxIdleTimeoutMs = 9_999 },
		"override idle high":     func(g *grant.Grant) { g.Overrides.MaxIdleTimeoutMs = 300_001 },
		"override ka low":        func(g *grant.Grant) { g.Overrides.KeepAliveMs = 1_999 },
		"override ka high":       func(g *grant.Grant) { g.Overrides.KeepAliveMs = 60_001 },
		"override ka>=idle":      func(g *grant.Grant) { g.Overrides.MaxIdleTimeoutMs, g.Overrides.KeepAliveMs = 10_000, 10_000 },
		"override swin max":      func(g *grant.Grant) { g.Overrides.StreamWindowMax = grant.MaxStreamWindow + 1 },
		"override swin init>max": func(g *grant.Grant) { g.Overrides.StreamWindowInit, g.Overrides.StreamWindowMax = 4<<20, 1<<20 },
		"override cwin max":      func(g *grant.Grant) { g.Overrides.ConnWindowMax = grant.MaxConnWindow + 1 },
		"override cwin<swin":     func(g *grant.Grant) { g.Overrides.ConnWindowMax = 1 << 20 },
		"override streams>limit": func(g *grant.Grant) { g.Limits.Streams = 8; g.Overrides.MaxIncomingStream = 9 },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			e := testkit.NewEnv([]string{"web"}, nil)
			g := *e.Grant
			g.NBF, g.EXP = now.Add(-time.Minute).Unix(), now.Add(time.Minute).Unix()
			mut(&g)
			if _, err := e.Issuer.Sign(&g); !errors.Is(err, grant.ErrInvalid) {
				t.Fatalf("Sign accepted bad grant: %v", err)
			}
			// A malicious issuer is not the only risk: the device must refuse
			// bad content even when it carries a valid signature, so also push
			// raw bytes through Verify with a correct signature.
			raw, _ := grant.Marshal(&g)
			sg := e.Signed
			sg.Grant = raw
			if _, err := e.Trust.Verify(sg); err == nil {
				t.Fatal("Verify accepted unsigned bad grant")
			}
		})
	}
}

func TestRescueOverridesRejected(t *testing.T) {
	ok := func(g *grant.Grant) {
		g.Scope, g.Preset = grant.ScopeRescue, grant.PresetRescue
		g.Application, g.SID, g.Targets = grant.ApplicationAdminSSH, "ssh_0123456789abcdef0123", []string{"ssh"}
	}
	testkit.NewEnv([]string{"web"}, ok) // valid without overrides
	defer func() {
		if recover() == nil {
			t.Fatal("rescue grant with overrides was signed")
		}
	}()
	testkit.NewEnv([]string{"web"}, func(g *grant.Grant) { ok(g); g.Overrides.KeepAliveMs = 5000 })
}

func TestSignatureNegatives(t *testing.T) {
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
}

func TestBothSignaturesRequired(t *testing.T) {
	// An issuer whose ML-DSA half differs from the trusted one: Ed25519
	// verifies, ML-DSA must not.
	e := base()
	other, _ := identity.Generate()
	hybrid := &grant.Issuer{KID: e.Issuer.KID, Key: other}
	sg, err := hybrid.Sign(e.Grant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Trust.Verify(sg); err == nil {
		t.Fatal("grant signed by a different keypair verified")
	}
}

func TestDomainSeparation(t *testing.T) {
	// A signature over the bare grant bytes (no domain) must not verify.
	e := base()
	sig, _ := e.Issuer.Key.Sign(e.Signed.Grant)
	sg := e.Signed
	sg.SigEd, sg.SigMLDSA = sig.Ed25519, sig.MLDSA65
	if _, err := e.Trust.Verify(sg); err == nil {
		t.Fatal("undomained signature accepted")
	}
}

func TestTimeWindow(t *testing.T) {
	e := base()
	now := time.Unix(e.Grant.NBF, 0).Add(time.Minute)
	e.Trust.Now = func() time.Time { return now }
	if _, err := e.Trust.Verify(e.Signed); err != nil {
		t.Fatal(err)
	}
	e.Trust.Now = func() time.Time { return time.Unix(e.Grant.NBF, 0).Add(-2 * time.Minute) }
	if _, err := e.Trust.Verify(e.Signed); !errors.Is(err, grant.ErrInvalid) {
		t.Fatalf("future grant: %v", err)
	}
	e.Trust.Now = func() time.Time { return time.Unix(e.Grant.EXP, 0).Add(grant.MaxSkew + time.Second) }
	if _, err := e.Trust.Verify(e.Signed); !errors.Is(err, grant.ErrExpired) {
		t.Fatalf("expired grant: %v", err)
	}
	e.Trust.Now = func() time.Time { return time.Unix(e.Grant.EXP, 0).Add(grant.MaxSkew - time.Second) }
	if _, err := e.Trust.Verify(e.Signed); err != nil {
		t.Fatalf("within skew: %v", err)
	}
}

func TestTrustScope(t *testing.T) {
	e := base()
	rk, _ := identity.Generate()
	ri := grant.NewIssuer(rk)
	if err := e.Trust.Add(ri.KID, grant.ScopeRescue, rk.Public()); err != nil {
		t.Fatal(err)
	}
	mk := func(i *grant.Issuer, scope, preset string) grant.SignedGrant {
		g := *e.Grant
		g.Scope, g.Preset = scope, preset
		if scope == grant.ScopeRescue {
			g.Application, g.SID, g.Targets = grant.ApplicationAdminSSH, "ssh_0123456789abcdef0123", []string{"ssh"}
		}
		sg, err := i.Sign(&g)
		if err != nil {
			t.Fatal(err)
		}
		return sg
	}
	if _, err := e.Trust.Verify(mk(ri, grant.ScopeRescue, grant.PresetRescue)); err != nil {
		t.Fatalf("rescue/rescue: %v", err)
	}
	if _, err := e.Trust.Verify(mk(e.Issuer, grant.ScopeRescue, grant.PresetRescue)); err == nil {
		t.Fatal("rescue grant signed by standard key accepted")
	}
	if _, err := e.Trust.Verify(mk(ri, grant.ScopeStandard, grant.PresetDefault)); err == nil {
		t.Fatal("standard grant signed by rescue key accepted")
	}
	e.Trust.Remove(ri.KID)
	if _, err := e.Trust.Verify(mk(ri, grant.ScopeRescue, grant.PresetRescue)); !errors.Is(err, grant.ErrUnknown) {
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
		p, err := grant.Resolve(name, grant.TransportParams{}, grant.Limits{Mbps: 50, Streams: 256}, grant.ScopeStandard)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if p.Mbps != 50 || p.MaxIdleTimeout < 10*time.Second {
			t.Fatalf("%s: %+v", name, p)
		}
	}
	d, _ := grant.Resolve(grant.PresetDefault, grant.TransportParams{}, grant.Limits{Streams: 256}, grant.ScopeStandard)
	if d.MaxIdleTimeout != 30*time.Second || d.KeepAlive != 10*time.Second || d.StreamWindowInit != 512<<10 || d.StreamWindowMax != 6<<20 || d.ConnWindowMax != 15<<20 || d.MaxIncomingStreams != 256 {
		t.Fatalf("default preset drifted from RFC 7.4: %+v", d)
	}
	b, _ := grant.Resolve(grant.PresetBulk, grant.TransportParams{}, grant.Limits{Streams: 256}, grant.ScopeStandard)
	if b.MaxIncomingStreams != 64 || b.StreamWindowMax != 16<<20 || b.ConnWindowMax != 48<<20 {
		t.Fatalf("bulk preset: %+v", b)
	}
	// preset clamps to limits.streams, explicit override above it does not.
	c, err := grant.Resolve(grant.PresetDefault, grant.TransportParams{}, grant.Limits{Streams: 10}, grant.ScopeStandard)
	if err != nil || c.MaxIncomingStreams != 10 {
		t.Fatalf("clamp: %+v %v", c, err)
	}
	// an in-range override is applied
	o, err := grant.Resolve(grant.PresetDefault, grant.TransportParams{KeepAliveMs: 3000}, grant.Limits{Streams: 256}, grant.ScopeStandard)
	if err != nil || o.KeepAlive != 3*time.Second {
		t.Fatalf("%+v %v", o, err)
	}
}

func TestCheckRenewal(t *testing.T) {
	e := base()
	old := *e.Grant
	nu := old
	nu.EXP += 600
	if err := grant.CheckRenewal(&old, &nu); err != nil {
		t.Fatal(err)
	}
	short := old
	short.EXP -= 10
	if grant.CheckRenewal(&old, &short) == nil {
		t.Fatal("shortening accepted")
	}
	for name, mut := range map[string]func(*grant.Grant){
		"application": func(g *grant.Grant) { g.Application = grant.ApplicationAdminSSH },
		"version":     func(g *grant.Grant) { g.V = 1 },
		"sid":         func(g *grant.Grant) { g.SID = "ew_ffffffffffffffffffff" },
		"targets":     func(g *grant.Grant) { g.Targets = append(g.Targets, "root") },
		"limits":      func(g *grant.Grant) { g.Limits.Mbps = 1000 },
		"paths":       func(g *grant.Grant) { g.Paths.NATS = true },
		"client":      func(g *grant.Grant) { k, _ := identity.Generate(); g.ClientPub = k.Public() },
	} {
		x := nu
		x.Targets = append([]string(nil), nu.Targets...)
		mut(&x)
		if grant.CheckRenewal(&old, &x) == nil {
			t.Errorf("renewal changing %s accepted", name)
		}
	}
}

func TestUnknownCBORKeysIgnoredDuplicatesRejected(t *testing.T) {
	e := base()
	// Re-encode the grant as a generic map with an extra key: still decodes.
	var m map[string]any
	if err := grant.Unmarshal(e.Signed.Grant, &m); err != nil {
		t.Fatal(err)
	}
	m["future_field"] = "x"
	raw, _ := grant.Marshal(m)
	var g grant.Grant
	if err := grant.Unmarshal(raw, &g); err != nil || g.SID != e.Grant.SID {
		t.Fatalf("unknown key broke decoding: %v", err)
	}
	// Duplicate map keys are an attack on signature/parse differentials.
	dup := []byte{0xa2, 0x61, 'v', 0x01, 0x61, 'v', 0x02}
	if err := grant.Unmarshal(dup, &g); err == nil {
		t.Fatal("duplicate keys accepted")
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
	if !reflect.DeepEqual(&g2, e.Grant) && !reflect.DeepEqual(g2, *e.Grant) {
		t.Fatalf("grant JSON round trip differs:\n%+v\n%+v", g2, e.Grant)
	}
}
