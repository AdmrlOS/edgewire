package path

import "github.com/pion/ice/v4"

// Pion exposes nomination callbacks, but no valid-pair callback. Sample the
// succeeded checklist independently: nomination can lag usable data by seconds.
func (p *ICEPath) observeCurrentValidPairs() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.observeValidPairsLocked(p.agent.GetCandidatePairsStats())
}

func (p *ICEPath) observeValidPairs(pairs []ice.CandidatePairStats) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.observeValidPairsLocked(pairs)
}

func (p *ICEPath) observeValidPairsLocked(pairs []ice.CandidatePairStats) {
	// Recovery may finish a sample after Close has retired the agent.
	select {
	case <-p.closed:
		return
	default:
	}
	if !p.firstValidPair.IsZero() {
		return
	}
	for _, pair := range pairs {
		if pair.State != ice.CandidatePairStateSucceeded {
			continue
		}
		p.firstValidPair = p.now()
		gen := p.gen.Load()
		emit(p.events, Event{Type: EventFirstValidPair, At: p.firstValidPair, Generation: gen})
		p.log.Debug("ice first valid pair", "event", "ice_first_valid_pair", "generation", gen, "at", p.firstValidPair)
		return
	}
}
