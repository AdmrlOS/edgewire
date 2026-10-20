package session

import (
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

// A saturating flow ends its ticket between Send calls. That gap must not
// let another flow start a new round and erase its unspent weighted share.
func TestSchedulerRoundPreservesBetweenSendCredit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sc := newSched(make(chan struct{}))
		hi := &schedEntry{w: High.Weight(), reg: true, inWrite: 1}
		lo := &schedEntry{w: Normal.Weight(), reg: true, inWrite: 1}
		sc.set[hi], sc.set[lo] = struct{}{}, struct{}{}
		hi.credit, lo.credit = sc.share(hi), sc.share(lo)
		sc.writers.Store(2)
		ht, lt := ticket{s: sc, e: hi, in: true}, ticket{s: sc, e: lo, in: true}
		ht.end()
		defer lt.end()
		if _, err := sc.acquire(&lt, lo.credit, nil, time.Time{}, 0); err != nil {
			t.Fatal(err)
		}
		// Fake time makes the between-call gap and deadline deterministic.
		if _, err := sc.acquire(&lt, 1, nil, time.Now().Add(time.Millisecond), 0); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("new round erased High's unspent credit between Sends: %v", err)
		}
		// No further Send arrives: idle expiry must wake the remaining flow,
		// prune the departed contender and allow progress without an outside event.
		if _, err := sc.acquire(&lt, 1, nil, time.Now().Add(time.Second), 0); err != nil {
			t.Fatal(err)
		}
		if hi.reg {
			t.Fatal("idle contender was not pruned")
		}
	})
}

// Isolate sender admission from QUIC queues, network loss and CPU timing.
// Both flows stay backlogged, but each datagram has a separate ticket, as in
// flow.Send. Check exact byte shares over many rounds, including tiny sends.
func TestSchedulerWeightedAdmission(t *testing.T) {
	for _, priorities := range [][2]Priority{{High, Normal}, {Normal, Low}, {Critical, High}, {Normal, Normal}} {
		t.Run(priorities[0].String()+"/"+priorities[1].String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sc := newSched(make(chan struct{}))
				entries := [2]*schedEntry{}
				var shares, totals [2]int
				for i, p := range priorities {
					entries[i] = &schedEntry{w: p.Weight(), reg: true, last: time.Now()}
					sc.set[entries[i]] = struct{}{}
				}
				sc.slow.Store(true)
				for i, e := range entries {
					shares[i] = sc.share(e)
					e.credit = shares[i]
				}
				for round := 0; round < 100; round++ {
					// Alternate service order without changing the required shares.
					for _, i := range []int{round % 2, 1 - round%2} {
						for left := shares[i]; left > 0; {
							n := min(left, 1000)
							tk, ok := sc.admitDatagram(entries[i], priorities[i], n, nil)
							tk.end()
							if !ok {
								t.Fatalf("round %d: dropped backlogged flow %d", round, i)
							}
							totals[i] += n
							left -= n
						}
					}
					for i, e := range entries {
						if e.credit != 0 {
							t.Fatalf("round %d flow %d: credit %d, want zero", round, i, e.credit)
						}
					}
				}
				for i, total := range totals {
					if total != 100*shares[i] {
						t.Fatalf("flow %d: %d bytes, want %d", i, total, 100*shares[i])
					}
				}
				// Integer division is the only rounding: adjacent shares are 52428:13107.
				if priorities[0] != priorities[1] && totals[0] != 4*totals[1] {
					t.Fatalf("admission not 4:1: %v", totals)
				}
			})
		})
	}
}
