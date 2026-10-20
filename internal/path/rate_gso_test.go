package path

import (
	"golang.org/x/net/ipv4"
	"testing"
	"testing/synctest"
	"time"
)

func TestRateOversizeSuperPacketsRepayDebt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := natsPair(t)
		r := NewRate(a, 1).(*RateConn)
		start := time.Now()
		for i := 0; i < 3; i++ {
			if err := r.wait(60000); err != nil {
				t.Fatal(err)
			}
		}
		if elapsed := time.Since(start); elapsed < time.Second {
			t.Fatalf("GSO debt bypass: 180KB at 1Mbps in %v", elapsed)
		}
	})
}

func TestDirectIngressRateAppliedToBatch(t *testing.T) {
	p := &ICEPath{packets: make(chan directPacket, 40), closed: make(chan struct{}), readChanged: make(chan struct{}), now: time.Now}
	p.info.Store(Info{Kind: Direct})
	r := NewRate(p, 1).(*RateConn)
	d := &directConn{MeterConn: NewMeter(p), p: p, receiveRates: []*RateConn{r}}
	for i := 0; i < 40; i++ {
		p.packets <- directPacket{data: make([]byte, 1200)}
	}
	// First read blocks only until the queued first packet; remaining drain is nonblocking.
	ms := make([]ipv4.Message, 40)
	for i := range ms {
		ms[i].Buffers = [][]byte{make([]byte, 2048)}
	}
	n, err := d.ReadBatch(ms, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n > 14 || n < 1 || r.IngressDropped() == 0 {
		t.Fatalf("batch admitted=%d dropped=%d", n, r.IngressDropped())
	}
}
