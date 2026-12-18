package path

import "testing"

// Targets are strictly better than the selected pair, host-host first, then
// by ICE pair priority; relay pairs are never targets.
func TestDirectUpgradeTargetOrder(t *testing.T) {
	cur := pairRef{id: "relay", class: classRelay}
	all := []pairRef{
		{id: "relay2", class: classRelay, prio: 9},
		{id: "srflx-hi", class: classDirect, prio: 8},
		{id: "host-lo", class: classHost, prio: 1},
		{id: "srflx-lo", class: classDirect, prio: 2},
		{id: "host-hi", class: classHost, prio: 5},
	}
	want := []string{"host-hi", "host-lo", "srflx-hi", "srflx-lo"}
	got := upgradeTargets(cur, all)
	if len(got) != len(want) {
		t.Fatalf("targets %+v", got)
	}
	for i := range want {
		if got[i].id != want[i] {
			t.Fatalf("target %d = %s, want %s", i, got[i].id, want[i])
		}
	}
	if ts := upgradeTargets(pairRef{class: classDirect}, all); len(ts) != 2 || ts[0].id != "host-hi" {
		t.Fatalf("from srflx: %+v", ts)
	}
	if ts := upgradeTargets(pairRef{class: classHost}, all); len(ts) != 0 {
		t.Fatalf("from host-host: %+v", ts)
	}
	many := make([]pairRef, 20)
	for i := range many {
		many[i] = pairRef{class: classDirect, prio: uint64(i)}
	}
	if ts := upgradeTargets(cur, many); len(ts) != upgradeMaxPairs || ts[0].prio != 19 {
		t.Fatalf("cap: %d targets", len(ts))
	}
}
