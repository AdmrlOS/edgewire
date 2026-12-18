package path

import (
	"time"

	"github.com/pion/transport/v5"
)

func AddrSignature(n transport.Net, f func(string) bool) string {
	if f == nil {
		f = DefaultInterfaceFilter
	}
	return addrSignature(n, f)
}

// SetClock replaces the path's clock (before Start).
func SetClock(p *ICEPath, f func() time.Time) { p.now = f }

// LocalRestart runs the common trigger action (spec/paths.md section 6.2).
func LocalRestart(p *ICEPath, why string) { p.localRestart(why) }

// LastInbound is the newest inbound STUN/consent/data receive time on the
// selected pair, as the recovery loop's T2 gate sees it (zero if none).
func LastInbound(p *ICEPath) time.Time {
	sel, ok := p.agent.GetSelectedCandidatePairStats()
	if !ok {
		return time.Time{}
	}
	var last time.Time
	for _, pair := range p.agent.GetCandidatePairsStats() {
		if pair.LocalCandidateID != sel.LocalCandidateID || pair.RemoteCandidateID != sel.RemoteCandidateID {
			continue
		}
		last = pair.LastPacketReceivedTimestamp
		for _, at := range []time.Time{pair.LastResponseTimestamp, pair.LastRequestReceivedTimestamp} {
			if at.After(last) {
				last = at
			}
		}
	}
	return last
}

// SetUpgradeTiming replaces the direct-upgrade probe schedule (before Start).
func SetUpgradeTiming(p *ICEPath, first, hold, most time.Duration) {
	p.upFirst, p.upHold, p.upMax = first, hold, most
}

// UpgradeProbes counts renomination requests the upgrade loop has sent.
func UpgradeProbes(p *ICEPath) int64 { return p.upProbes.Load() }

// SetLegacyPairEvents makes p report every selection callback as a path
// change, like an endpoint without the direct upgrade (before Start).
func SetLegacyPairEvents(p *ICEPath) { p.legacyPairEvents = true }
