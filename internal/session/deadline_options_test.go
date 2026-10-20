package session

import (
	"context"
	"testing"
	"time"
)

func TestDeadlineRejectDurationBeforeConversion(t *testing.T) {
	for _, d := range []time.Duration{-time.Millisecond, 60*time.Second + time.Nanosecond, 10*time.Millisecond - time.Nanosecond} {
		p := mustPair(t, pairOpts{})
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		_, err := p.cli.OpenFlow(ctx, "udp", WithDeadline(d, "stream", 4096))
		cancel()
		if code(err) != RelUnsupported {
			t.Fatalf("%v: %v", d, err)
		}
	}
}
