package path

import (
	"bytes"
	"net"
	"testing"
	"time"

	quic "github.com/AdmrlOS/quic-go"
)

func TestDirectOnlyRefusesRemoteRelay(t *testing.T) {
	p, err := NewICE(ICEConfig{DirectOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, ok := p.acceptCandidate(candLine("203.0.113.7", 4000, "relay")); ok {
		t.Fatal("remote TURN candidate accepted")
	}
	if _, ok := p.acceptCandidate(candLine("203.0.113.7", 4000, "host")); !ok {
		t.Fatal("direct candidate refused")
	}
}

func TestDirectRateLimitPreservesCapabilities(t *testing.T) {
	for _, local := range []bool{false, true} {
		t.Run(map[bool]string{false: "signed", true: "local"}[local], func(t *testing.T) {
			c, peer := icePair(t)
			var base PathConn = c
			if !local {
				base = NewRate(base, 1)
			}
			mc := NewMeter(base)
			base = mc
			if local {
				base = NewSendRate(base, 1)
			}
			pc := QUICPacketConn(base)
			oob, ok := pc.(quic.OOBCapablePacketConn)
			if !ok {
				t.Fatal("rate cap disabled direct UDP capabilities")
			}
			payload := bytes.Repeat([]byte{0x40}, 1200)
			received := make(chan error, 1)
			go func() {
				_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
				b := make([]byte, 2048)
				for i := 0; i < 40; i++ {
					n, _, err := peer.ReadFrom(b)
					if err != nil {
						received <- err
						return
					}
					if !bytes.Equal(b[:n], payload) {
						received <- net.ErrWriteToConnected
						return
					}
				}
				received <- nil
			}()
			start := time.Now()
			for i := 0; i < 40; i++ {
				if _, _, err := oob.WriteMsgUDP(payload, nil, nil); err != nil {
					t.Fatal(err)
				}
			}
			if elapsed := time.Since(start); elapsed < 200*time.Millisecond {
				t.Fatalf("rate bypassed: 48KB in %v", elapsed)
			}
			if err := <-received; err != nil {
				t.Fatal(err)
			}
		})
	}
}
