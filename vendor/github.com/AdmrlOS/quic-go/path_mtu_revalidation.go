package quic

import (
	"github.com/AdmrlOS/quic-go/internal/monotime"
	"github.com/AdmrlOS/quic-go/internal/protocol"
)

// RevalidatePathMTU tells QUIC that the packet transport changed underneath its
// stable peer address. It asynchronously returns to 1200 bytes and reprobes.
// Calls are safe concurrently and coalesced; congestion state is preserved.
func (c *Conn) RevalidatePathMTU() {
	c.pathMTURevalidation.Store(true)
	c.scheduleSending()
}

func (c *Conn) applyPathMTURevalidation() {
	if !c.pathMTURevalidation.Swap(false) || c.mtuDiscoverer == nil {
		return
	}
	c.mtuDiscoverer.Reset(protocol.MinInitialPacketSize, c.maxMTU())
	c.maxPayloadSizeEstimate.Store(uint32(estimateMaxPayloadSize(protocol.MinInitialPacketSize)))
	if c.sentPacketHandler != nil {
		c.sentPacketHandler.SetMaxDatagramSize(protocol.MinInitialPacketSize)
	}
	if c.handshakeConfirmed && !c.config.DisablePathMTUDiscovery && c.conn.capabilities().DF {
		c.mtuDiscoverer.Start(monotime.Now())
	}
}
