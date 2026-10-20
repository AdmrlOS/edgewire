package session

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AdmrlOS/edgewire/internal/cc"
	quic "github.com/AdmrlOS/quic-go"
)

type stalledController struct {
	quic.CongestionController
	stalled atomic.Bool
}

func (s *stalledController) CanSend(n int64) bool {
	return !s.stalled.Load() && s.CongestionController.CanSend(n)
}

func TestTransportExpiresAfterControllerStall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var controller *stalledController
		p := mustPair(t, pairOpts{cliMod: func(c *Config) {
			c.controllerFactory = func(rtt quic.CongestionRTTStats, mtu int64) quic.CongestionController {
				controller = &stalledController{CongestionController: new(cc.Estimate).Factory(rtt, mtu)}
				return controller
			}
		}})
		// CanSend can already have returned true in the QUIC sender when the
		// stall flag changes. Drain that iteration before admitting test frames.
		synctest.Wait()
		controller.stalled.Store(true)
		synctest.Wait()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		until := time.Now().Add(50 * time.Millisecond)
		var outcomes [3]atomic.Uint64
		for range 32 {
			if err := p.cli.q.SendDatagramDeadline(ctx, []byte{0, 1}, until, func(v quic.DatagramOutcome) { outcomes[v].Add(1) }); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(1100 * time.Millisecond)
		controller.stalled.Store(false)
		// A peer packet wakes packetization, which must discard every stale frame.
		if err := p.dev.q.SendDatagram([]byte{0}); err != nil {
			t.Fatal(err)
		}
		if err := p.cli.q.SendDatagram([]byte{0}); err != nil {
			t.Fatal(err)
		}
		limit := time.Now().Add(time.Second)
		for p.cli.q.ConnectionStats().DatagramsExpired < 32 && time.Now().Before(limit) {
			time.Sleep(time.Millisecond)
		}
		if expired := p.cli.Stats().DatagramsExpired; expired != 32 {
			t.Fatalf("expired=%d, want 32; outcomes expired=%d packetized=%d discarded=%d", expired, outcomes[quic.DatagramExpired].Load(), outcomes[quic.DatagramPacketized].Load(), outcomes[quic.DatagramDiscarded].Load())
		}
		if n := p.dev.dgRecv.Load(); n != 0 {
			t.Fatalf("late payloads delivered after stall: %d", n)
		}
	})
}
