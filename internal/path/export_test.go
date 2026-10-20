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
