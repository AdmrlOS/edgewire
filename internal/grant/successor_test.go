package grant_test

import (
	"errors"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

// succ builds a successor of e.Grant: rev+1, later exp, then mod.
func succ(e *testkit.Env, mod func(*grant.Grant)) *grant.Grant {
	nu := *e.Grant
	nu.Rev++
	nu.EXP += 600
	nu.Targets = append([]string(nil), e.Grant.Targets...)
	if mod != nil {
		mod(&nu)
	}
	return &nu
}

func newTracker(e *testkit.Env, avail ...string) *grant.Tracker {
	tr := grant.NewTracker(e.Grant)
	tr.Available = func(added []string) error {
		for _, a := range added {
			ok := false
			for _, s := range avail {
				ok = ok || s == a
			}
			if !ok {
				return errors.New(a + " not offered")
			}
		}
		return nil
	}
	return tr
}

// spec/grant.md section 5 and vectors/CASES.md section 3: one test row per
// verdict case.
func TestSuccessorVerdicts(t *testing.T) {
	e := testkit.NewEnv([]string{"a", "b", "c"}, nil)
	other, _ := identity.Generate()
	now := time.Now()
	type row struct {
		name  string
		mod   func(*grant.Grant)
		want  error // nil = ok
		kind  grant.Change
		avail []string
	}
	rows := []row{
		{"1 renewal rev+1 later exp", nil, nil, grant.Renewal, nil},
		{"2 upgrade adding an available service", func(g *grant.Grant) { g.Targets = []string{"a", "b", "c", "d"} }, nil, grant.Upgrade, []string{"d"}},
		{"3 upgrade adding an unavailable service", func(g *grant.Grant) { g.Targets = []string{"a", "b", "c", "d"} }, grant.ErrTargetDenied, 0, nil},
		{"4 shrink to a subset", func(g *grant.Grant) { g.Targets = []string{"a"} }, nil, grant.Shrink, nil},
		{"5 shrink to the empty set", func(g *grant.Grant) { g.Targets = []string{} }, grant.ErrInvalid, 0, nil},
		{"6 add and remove at once", func(g *grant.Grant) { g.Targets = []string{"a", "d"} }, grant.ErrInvalid, 0, []string{"d"}},
		{"7a rev equal", func(g *grant.Grant) { g.Rev = e.Grant.Rev }, grant.ErrInvalid, 0, nil},
		{"7b rev lower", func(g *grant.Grant) { g.Rev = 0 }, grant.ErrInvalid, 0, nil},
		{"9 principal", func(g *grant.Grant) { g.Principal = "user:mallory" }, grant.ErrInvalid, 0, nil},
		{"9 client_pub", func(g *grant.Grant) { g.ClientPub = other.Public() }, grant.ErrInvalid, 0, nil},
		{"9 device_pub", func(g *grant.Grant) { g.DevicePub = other.Public() }, grant.ErrInvalid, 0, nil},
		{"9 ice_servers", func(g *grant.Grant) { g.ICEServers = []grant.ICEServer{{URLs: []string{"stun:x:3478"}}} }, grant.ErrInvalid, 0, nil},
		{"9 limits", func(g *grant.Grant) { g.Limits.Mbps = 1000 }, grant.ErrInvalid, 0, nil},
		{"9 preset", func(g *grant.Grant) { g.Preset = grant.PresetBulk }, grant.ErrInvalid, 0, nil},
		{"9 paths", func(g *grant.Grant) { g.Paths.Relay = true }, grant.ErrInvalid, 0, nil},
		{"9 application", func(g *grant.Grant) { g.Application = "admin-ssh" }, grant.ErrInvalid, 0, nil},
		{"9 scope", func(g *grant.Grant) { g.Scope = "rescue" }, grant.ErrInvalid, 0, nil},
		{"9 org", func(g *grant.Grant) { g.Org = "33333333-3333-4333-8333-333333333333" }, grant.ErrInvalid, 0, nil},
		{"9 dev", func(g *grant.Grant) { g.Dev = "33333333-3333-4333-8333-333333333333" }, grant.ErrInvalid, 0, nil},
		{"9 sid", func(g *grant.Grant) { g.SID = "ew_ffffffffffffffffffff" }, grant.ErrInvalid, 0, nil},
		{"9 liveness", func(g *grant.Grant) { g.Liveness = grant.LivenessEconomy }, grant.ErrInvalid, 0, nil},
		{"9 overrides", func(g *grant.Grant) { g.Overrides.KeepAliveMs = 5000 }, grant.ErrInvalid, 0, nil},
		{"10 exp earlier", func(g *grant.Grant) { g.EXP = e.Grant.EXP - 1 }, grant.ErrInvalid, 0, nil},
		{"nbf too far ahead", func(g *grant.Grant) { g.NBF = now.Add(time.Hour).Unix() }, grant.ErrInvalid, 0, nil},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			tr := newTracker(e, r.avail...)
			nu := succ(e, r.mod)
			kind, err := tr.Check(nu, now)
			if r.want == nil {
				if err != nil || kind != r.kind {
					t.Fatalf("kind %v err %v", kind, err)
				}
				return
			}
			if !errors.Is(err, r.want) {
				t.Fatalf("err %v, want %v", err, r.want)
			}
			if tr.Current() != e.Grant || tr.HighestRev() != e.Grant.Rev {
				t.Fatal("a rejected successor changed the tracker")
			}
		})
	}
}

// spec/grant.md section 5 rule 3: the highest accepted rev is persisted, so a
// superset grant cannot be replayed after a shrink (CASES 3 case 8).
func TestReplayOfSupersetAfterShrinkRejected(t *testing.T) {
	e := testkit.NewEnv([]string{"a", "b", "c"}, nil)
	tr := newTracker(e)
	now := time.Now()
	superset := e.Grant // rev 1, a b c
	shrunk := succ(e, func(g *grant.Grant) { g.Targets = []string{"a"} })
	if k, removed, err := tr.Accept(shrunk, now); err != nil || k != grant.Shrink || len(removed) != 2 {
		t.Fatalf("%v %v %v", k, removed, err)
	}
	if tr.HighestRev() != shrunk.Rev {
		t.Fatal(tr.HighestRev())
	}
	// A signed superset with a still-valid exp: rejected on rev alone.
	replay := *superset
	replay.EXP += 1200
	if _, err := tr.Check(&replay, now); !errors.Is(err, grant.ErrInvalid) {
		t.Fatalf("replay of the pre-shrink superset: %v", err)
	}
	// Even with a rev that is not higher than the shrink's.
	replay.Rev = shrunk.Rev
	if _, err := tr.Check(&replay, now); !errors.Is(err, grant.ErrInvalid) {
		t.Fatalf("equal rev: %v", err)
	}
}

// spec/grant.md section 5 rule 7: a session accumulates at most 16 upgrades;
// the 17th is LIMIT_EXCEEDED, and renewals and shrinks are unaffected.
func TestSeventeenthUpgradeLimitExceeded(t *testing.T) {
	names := []string{"s00"}
	e := testkit.NewEnv(names, nil)
	all := []string{"s00"}
	for i := 1; i <= 17; i++ {
		all = append(all, "s"+string(rune('0'+i/10))+string(rune('0'+i%10)))
	}
	tr := newTracker(e, all...)
	now := time.Now()
	cur := e.Grant
	for i := 1; i <= 16; i++ {
		nu := *cur
		nu.Rev++
		nu.EXP += 60
		nu.Targets = append([]string(nil), all[:i+1]...)
		if _, _, err := tr.Accept(&nu, now); err != nil {
			t.Fatalf("upgrade %d: %v", i, err)
		}
		cur = &nu
	}
	if tr.Upgrades() != 16 {
		t.Fatal(tr.Upgrades())
	}
	nu := *cur
	nu.Rev++
	nu.EXP += 60
	nu.Targets = append([]string(nil), all[:18]...)
	if _, err := tr.Check(&nu, now); !errors.Is(err, grant.ErrLimitExceeded) {
		t.Fatalf("17th upgrade: %v", err)
	}
	// Renewal and shrink still work.
	ren := *cur
	ren.Rev++
	ren.EXP += 60
	if k, _, err := tr.Accept(&ren, now); err != nil || k != grant.Renewal {
		t.Fatalf("%v %v", k, err)
	}
	shr := ren
	shr.Rev++
	shr.Targets = all[:3]
	if k, _, err := tr.Accept(&shr, now); err != nil || k != grant.Shrink {
		t.Fatalf("%v %v", k, err)
	}
}

// A rejected successor leaves the old grant in force (rule 6): the next valid
// one is still judged against it.
func TestFailedUpgradeKeepsOldGrant(t *testing.T) {
	e := testkit.NewEnv([]string{"a"}, nil)
	tr := newTracker(e, "b")
	now := time.Now()
	bad := succ(e, func(g *grant.Grant) { g.Targets = []string{"a", "zzz"} })
	if _, _, err := tr.Accept(bad, now); !errors.Is(err, grant.ErrTargetDenied) {
		t.Fatal(err)
	}
	good := succ(e, func(g *grant.Grant) { g.Targets = []string{"a", "b"} }) // same rev: the rejected one never counted
	if k, _, err := tr.Accept(good, now); err != nil || k != grant.Upgrade {
		t.Fatalf("%v %v", k, err)
	}
	if tr.Upgrades() != 1 {
		t.Fatal(tr.Upgrades())
	}
}

// The internal rescue application renews without revisions and may not change
// targets.

func TestImmutable(t *testing.T) {
	e := base()
	a := *e.Grant
	b := succ(e, func(g *grant.Grant) { g.Targets = []string{"x"} })
	if !grant.Immutable(&a, b) {
		t.Fatal("rev, targets, nbf and exp are the mutable fields")
	}
	b.Liveness.RestartGraceMs++
	if grant.Immutable(&a, b) {
		t.Fatal("liveness is immutable")
	}
}
