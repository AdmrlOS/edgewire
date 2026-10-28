package session

import (
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/path"
	"testing"
	"time"
)

type initialRTTPath struct {
	path.PathConn
	rtt time.Duration
}

func (p initialRTTPath) InitialRTT() time.Duration { return p.rtt }

func TestForkReceiveGapBudget(t *testing.T) {
	for _, window := range []uint64{16 << 10, 4 << 20, 256 << 20} {
		q := (&Config{}).qconfig(grant.Params{StreamWindowMax: window})
		want := int(min(uint64(16384), max(uint64(1000), window/1200)))
		if q.MaxStreamGaps != want {
			t.Fatalf("window %d gaps %d want %d", window, q.MaxStreamGaps, want)
		}
	}
}
func TestForkAckFrequencyDefault(t *testing.T) {
	q := (&Config{}).qconfig(grant.Params{})
	if !q.EnableAckFrequency || q.AckFrequencyPolicy != nil {
		t.Fatal("both endpoints must use negotiated default ACK policy")
	}
}
func TestForkInitialRTT(t *testing.T) {
	for _, rtt := range []time.Duration{0, -1, time.Microsecond, 230 * time.Millisecond, 4 * time.Second} {
		q := (&Config{Path: initialRTTPath{rtt: rtt}}).qconfig(grant.Params{})
		want := rtt
		if want <= 0 {
			want = 0
		} else {
			want = min(2*time.Second, max(time.Millisecond, want))
		}
		if q.InitialRTT != want {
			t.Fatalf("rtt %v got %v want %v", rtt, q.InitialRTT, want)
		}
	}
	if q := (&Config{}).qconfig(grant.Params{}); q.InitialRTT != 0 {
		t.Fatal("unknown RTT must preserve fork default")
	}
}
