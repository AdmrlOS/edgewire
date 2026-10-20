package path

import (
	"github.com/pion/ice/v4"
	"testing"
	"time"
)

func TestFirstValidPairBeforeNomination(t *testing.T) {
	p, err := NewICE(ICEConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	at := time.Now()
	p.now = func() time.Time { return at }
	p.observeValidPairs([]ice.CandidatePairStats{{State: ice.CandidatePairStateInProgress}})
	if !p.Recovery().FirstValidPair.IsZero() {
		t.Fatal("nonvalid pair recorded")
	}
	p.observeValidPairs([]ice.CandidatePairStats{{State: ice.CandidatePairStateSucceeded, Nominated: false}})
	if got := p.Recovery().FirstValidPair; !got.Equal(at) {
		t.Fatalf("first valid = %v, want %v", got, at)
	}
	select {
	case e := <-p.Events():
		if e.Type != EventFirstValidPair || !e.At.Equal(at) || e.Generation != 0 {
			t.Fatalf("event %+v", e)
		}
	default:
		t.Fatal("missing event")
	}
	at = at.Add(time.Second)
	p.observeValidPairs([]ice.CandidatePairStats{{State: ice.CandidatePairStateSucceeded}})
	select {
	case e := <-p.Events():
		t.Fatalf("duplicate event %+v", e)
	default:
	}
}
