package path

import "testing"

func TestLocalSendRateKeepsIngress(t *testing.T) {
	base := &RateConn{}
	p := NewSendRate(base, 2)
	r, ok := p.(*sendRateConn)
	if !ok || r.PathConn != base || r.sender.rate != 250000 {
		t.Fatalf("local sender wrapper = %#v", p)
	}
	if NewSendRate(base, 0) != base {
		t.Fatal("zero cap wraps path")
	}
}
