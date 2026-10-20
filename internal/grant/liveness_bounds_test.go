package grant

import (
	"testing"
	"time"
)

func TestLivenessSignedBounds(t *testing.T) {
	l := LivenessFast
	if l.ICEDisconnectedMinMs != 1500 || l.ICEDisconnectedMaxMs != 4000 {
		t.Fatalf("fast bounds: %+v", l)
	}
	if got := l.SilenceThreshold(0); got != 1500*time.Millisecond {
		t.Fatalf("clean: %v", got)
	}
	if got := l.SilenceThreshold(.18); got <= l.Disconnected() || got > 4*time.Second {
		t.Fatalf("lossy: %v", got)
	}
	l.ICEDisconnectedMinMs, l.ICEDisconnectedMaxMs = 2500, 2500
	for _, loss := range []float64{0, .1, .18, 1} {
		if got := l.SilenceThreshold(loss); got != 2500*time.Millisecond {
			t.Fatalf("pinned: %v", got)
		}
	}
	l.ICEDisconnectedMaxMs = 2400
	if l.Check(time.Minute) == nil {
		t.Fatal("accepted inverted bounds")
	}
	l = LivenessEconomy
	if l.Check(30*time.Second) == nil {
		t.Fatal("accepted max+grace beyond idle/2")
	}
}
