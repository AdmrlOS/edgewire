package session

import (
	"context"
	"testing"
	"time"
)

func TestLossyRejectDurationBeforeConversion(t *testing.T) {
	p := mustPair(t, pairOpts{})
	for _, d := range []time.Duration{0, -time.Millisecond, time.Microsecond, time.Second + time.Millisecond, (1<<32 + 1) * time.Millisecond} {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		_, err := p.cli.OpenFlow(ctx, "udp", WithLossy(1000, d, 500000))
		cancel()
		if code(err) != RelUnsupported {
			t.Fatalf("duration=%s err=%v", d, err)
		}
	}
}
