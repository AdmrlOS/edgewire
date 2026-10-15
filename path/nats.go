package path

import (
	"context"

	"github.com/AdmrlOS/edgewire/signal"
)

// NATSConn carries one QUIC packet per pkt frame over a Signaler. Incoming
// pkt frames must be fed to Deliver by whoever reads the signaler (the ICE
// pump does this via ICEConfig.OnPkt).
type NATSConn struct {
	*queueConn
}

// NewNATS builds a packet relay over sig.
func NewNATS(sig signal.Signaler) *NATSConn {
	q := newQueueConn(func(b []byte) error {
		return sig.Send(context.Background(), signal.Frame{T: signal.TPkt, Pkt: b})
	}, Info{Kind: NATS})
	return &NATSConn{q}
}
