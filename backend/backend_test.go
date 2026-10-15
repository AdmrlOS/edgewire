package backend

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
	"github.com/AdmrlOS/edgewire/signal"
)

const (
	org = "11111111-1111-4111-8111-111111111111"
	dev = "22222222-2222-4222-8222-222222222222"
)

func setup(t *testing.T) (*grant.Issuer, *grant.TrustStore, MintParams) {
	t.Helper()
	ik, _ := identity.Generate()
	ck, _ := identity.Generate()
	dk, _ := identity.Generate()
	iss := grant.NewIssuer(ik)
	tr := grant.NewTrustStore()
	if err := tr.Add(iss.KID, grant.ScopeStandard, ik.Public()); err != nil {
		t.Fatal(err)
	}
	return iss, tr, MintParams{Application: grant.ApplicationWorkloadForward, Org: org, Dev: dev, Principal: "user:a", ClientPub: ck.Public(), DevicePub: dk.Public(),
		Targets: []string{"http"}, STUNURLs: []string{"stun:stun.example:3478"},
		TURNURLs: []string{"turn:203.0.113.1:3478?transport=udp", "turns:turn.example:443"}, TURNSecret: []byte("s3cret")}
}

func TestMintGrantVerifies(t *testing.T) {
	iss, tr, p := setup(t)
	p.Relay = true
	sg, g, err := MintGrant(iss, p)
	if err != nil {
		t.Fatal(err)
	}
	v, err := tr.Verify(sg)
	if err != nil {
		t.Fatal(err)
	}
	if v.V != grant.VersionApplication || v.Application != grant.ApplicationWorkloadForward || v.SID != g.SID || !strings.HasPrefix(v.SID, "ew_") || !v.Paths.Relay || v.Paths.NATS {
		t.Fatalf("%+v", v)
	}
	if time.Duration(v.EXP-v.NBF)*time.Second != DefaultTTL {
		t.Fatalf("ttl %d", v.EXP-v.NBF)
	}
	if len(v.ICEServers) != 2 || v.ICEServers[1].Username == "" {
		t.Fatalf("%+v", v.ICEServers)
	}
}

func TestRelayOffStripsTURN(t *testing.T) {
	iss, _, p := setup(t)
	p.Relay = false
	_, g, err := MintGrant(iss, p)
	if err != nil {
		t.Fatal(err)
	}
	if g.Paths.Relay || len(g.ICEServers) != 1 || strings.HasPrefix(g.ICEServers[0].URLs[0], "turn") {
		t.Fatalf("relay=false grant carries TURN: %+v", g)
	}
	p.Relay = true
	p.TURNSecret = nil
	if _, _, err := MintGrant(iss, p); err == nil {
		t.Fatal("relay without secret accepted")
	}
}

func TestNATSPathPolicy(t *testing.T) {
	iss, _, p := setup(t)
	p.NATS = true
	if _, _, err := MintGrant(iss, p); err == nil {
		t.Fatal("customer grant with nats path accepted")
	}
	p.Internal = true
	if _, g, err := MintGrant(iss, p); err != nil || !g.Paths.NATS {
		t.Fatalf("internal: %v", err)
	}
	p.Internal, p.Scope, p.SIDPrefix = false, grant.ScopeRescue, "ssh"
	p.Application, p.Targets = grant.ApplicationAdminSSH, []string{"ssh"}
	_, g, err := MintGrant(iss, p)
	if err == nil {
		// issuer kid is standard-only in this store, but minting does not check it
		if g.Preset != grant.PresetRescue || !strings.HasPrefix(g.SID, "ssh_") {
			t.Fatalf("%+v", g)
		}
	} else {
		t.Fatal(err)
	}
}

func TestMintRejectsBadInput(t *testing.T) {
	iss, _, p := setup(t)
	for _, application := range []string{"", "unknown", grant.ApplicationAdminSSH, grant.ApplicationWorkloadExec, grant.ApplicationAdminDebug} {
		bad := p
		bad.Application = application
		if _, _, err := MintGrant(iss, bad); !errors.Is(err, grant.ErrInvalid) {
			t.Fatalf("inferred or inconsistent application %q: %v", application, err)
		}
	}
	if _, _, err := MintGrant(nil, p); err == nil {
		t.Fatal("nil issuer")
	}
	bad := p
	bad.Targets = nil
	if _, _, err := MintGrant(iss, bad); !errors.Is(err, grant.ErrInvalid) {
		t.Fatalf("no targets: %v", err)
	}
	bad = p
	bad.Overrides.MaxIdleTimeoutMs = 1
	if _, _, err := MintGrant(iss, bad); !errors.Is(err, grant.ErrInvalid) {
		t.Fatalf("bad override: %v", err)
	}
	bad = p
	bad.SIDPrefix = "zzz"
	if _, _, err := MintGrant(iss, bad); err == nil {
		t.Fatal("bad prefix")
	}
	bad = p
	bad.TTL = 24 * time.Hour
	if _, _, err := MintGrant(iss, bad); err == nil {
		t.Fatal("day-long ttl")
	}
}

func TestTURNCredentials(t *testing.T) {
	exp := time.Unix(1_800_000_000, 0)
	u, c := TURNCredentials([]byte("secret"), "ew_0123456789abcdef0123", exp)
	if u != "1800000000:ew_0123456789abcdef0123" {
		t.Fatal(u)
	}
	m := hmac.New(sha1.New, []byte("secret"))
	m.Write([]byte(u))
	if c != base64.StdEncoding.EncodeToString(m.Sum(nil)) {
		t.Fatal("credential is not base64(HMAC-SHA1(secret, username))")
	}
	_, c2 := TURNCredentials([]byte("other"), "ew_0123456789abcdef0123", exp)
	if c == c2 {
		t.Fatal("secret ignored")
	}
}

func TestSessionPerms(t *testing.T) {
	sid := "ew_0123456789abcdef0123"
	p, err := SessionPerms("dev-1", sid)
	if err != nil {
		t.Fatal(err)
	}
	if p.PubAllow[0] != "cmd.dev-1.ew."+sid+".c2s" || p.SubAllow[0] != "edge.dev-1.ew."+sid+".s2c" ||
		p.SubAllow[1] != "_INBOX."+sid+".>" || p.MaxSubs != 16 || len(p.PubDeny) != 3 {
		t.Fatalf("%+v", p)
	}
	if _, err := SessionPerms("dev.>", sid); err == nil {
		t.Fatal("wildcard device accepted")
	}
	if _, err := SessionPerms("dev-1", "ew_x"); err == nil {
		t.Fatal("bad sid accepted")
	}
}

type fakeMinter struct{ can bool }

func (f fakeMinter) CanMint(r string) bool { return f.can && r == RoleEdgeWireSession }
func (f fakeMinter) MintSession(role, dev, sid, pub string, ttl time.Duration) (string, error) {
	return "jwt:" + role + ":" + dev + ":" + sid + ":" + pub, nil
}

func TestSessionResponse(t *testing.T) {
	iss, _, p := setup(t)
	sg, g, _ := MintGrant(iss, p)
	if _, err := NewSessionResponse(fakeMinter{false}, g, sg, signal.ICEInfo{}, nil, "UABC"); !errors.Is(err, ErrCannotMint) {
		t.Fatalf("fail-closed: %v", err)
	}
	if _, err := NewSessionResponse(nil, g, sg, signal.ICEInfo{}, nil, "UABC"); !errors.Is(err, ErrCannotMint) {
		t.Fatal("nil minter")
	}
	r, err := NewSessionResponse(fakeMinter{true}, g, sg, signal.ICEInfo{Ufrag: "u", Pwd: "p"}, []string{"nats://x"}, "UABC")
	if err != nil {
		t.Fatal(err)
	}
	if r.InboxPrefix != "_INBOX."+g.SID || !strings.HasPrefix(r.NATSJWT, "jwt:edgewire-session:"+dev) {
		t.Fatalf("%+v", r)
	}
	b, _ := json.Marshal(r)
	var back SessionResponse
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if _, err := back.SignedGrant.Decode(); err != nil {
		t.Fatalf("grant did not survive JSON: %v", err)
	}
	_ = context.Background
}

func TestTURNTTL(t *testing.T) {
	iss, _, p := setup(t)
	p.Relay = true
	p.Now = time.Unix(1_800_000_000, 0)
	turnExp := func(p MintParams) int64 {
		t.Helper()
		_, g, err := MintGrant(iss, p)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range g.ICEServers {
			if s.Username != "" {
				var exp int64
				for _, c := range strings.SplitN(s.Username, ":", 2)[0] {
					exp = exp*10 + int64(c-'0')
				}
				return exp
			}
		}
		t.Fatal("no TURN server")
		return 0
	}
	if got, want := turnExp(p), p.Now.Add(DefaultTURNTTL).Unix(); got != want {
		t.Fatalf("default: %d want %d", got, want)
	}
	p.TURNTTL = 48 * time.Hour
	if got, want := turnExp(p), p.Now.Add(48*time.Hour).Unix(); got != want {
		t.Fatalf("explicit: %d want %d", got, want)
	}
	p.TURNTTL = time.Second // floor: grant TTL + TURNExtra
	if got, want := turnExp(p), p.Now.Add(DefaultTTL+TURNExtra).Unix(); got != want {
		t.Fatalf("floor: %d want %d", got, want)
	}
}
