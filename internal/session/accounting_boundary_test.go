package session

import (
	"github.com/AdmrlOS/edgewire/internal/accounting"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"testing"
)

type accountingRoute struct {
	path.PathConn
	kind path.Kind
}

func (p *accountingRoute) Path() path.Info { return path.Info{Kind: p.kind} }

// The observer is a neutral counter, not a billing envelope or signed emitter.
func TestGenericAccountingRouteAtEvent(t *testing.T) {
	cp, _ := testkit.MemPair(t)
	route := &accountingRoute{PathConn: cp, kind: path.Direct}
	counter := new(accounting.Counters)
	c := &Conn{cfg: Config{Path: route, Payload: counter}}
	c.count(true, 3)
	route.kind = path.RelayTLS
	c.count(true, 5)
	c.count(false, 2)
	c.count(false, 0)
	c.count(false, -1)
	if counter.Bytes("direct", true) != 3 || counter.Bytes("relay_tls", true) != 5 || counter.Total(false) != 2 {
		t.Fatal("route attribution did not follow accounting event")
	}
}

func TestStatsWithoutPayloadObserver(t *testing.T) {
	p := mustPair(t, pairOpts{devMod: func(c *Config) { c.Payload = nil }})
	if s := p.dev.Stats(); s.AppTx != 0 || s.AppRx != 0 {
		t.Fatal("unobserved payload must be zero")
	}
}
