// Package path provides the net.PacketConn implementations QUIC runs over:
// ICE, NATS packet relay, a hot-swappable switch, byte metering and rate
// limiting.
package path

import (
	"net"
	"time"
)

// Kind classifies the physical path a packet takes.
type Kind int

const (
	Direct Kind = iota
	RelayUDP
	RelayTLS
	NATS
	numKinds
)

// Kinds lists all kinds in order.
var Kinds = []Kind{Direct, RelayUDP, RelayTLS, NATS}

func (k Kind) String() string {
	switch k {
	case Direct:
		return "direct"
	case RelayUDP:
		return "relay_udp"
	case RelayTLS:
		return "relay_tls"
	case NATS:
		return "nats"
	}
	return "unknown"
}

// Relayed reports whether the path goes through a TURN or NATS relay.
func (k Kind) Relayed() bool { return k != Direct }

// Info describes the current path.
type Info struct {
	Kind       Kind
	LocalType  string // ICE candidate types, empty for NATS
	RemoteType string
	// Local and Remote are the selected ICE pair's "ip:port" endpoints
	// (candidate addresses as ICE reports them; for a relay the local one is
	// the TURN-allocated address). Empty for NATS.
	Local, Remote string
	RTT           time.Duration // filled in by the session from QUIC stats
}

// EventType enumerates path events.
type EventType int

const (
	EventPathChanged EventType = iota
	EventDegraded
)

// Event is emitted on path changes.
type Event struct {
	Type   EventType
	Info   Info
	Reason string
}

// PathConn is the packet transport under QUIC.
type PathConn interface {
	net.PacketConn
	Path() Info
	// Events is closed when the conn is closed. Slow readers lose events.
	Events() <-chan Event
}

// virtualAddr is what QUIC sees as the peer address, so the real path can
// change underneath without QUIC noticing a migration.
var (
	virtualLocal  = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4433}
	virtualRemote = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 4433}
)

// VirtualRemote is the fixed remote address used for Dial.
func VirtualRemote() net.Addr { return virtualRemote }

func emit(ch chan Event, e Event) {
	select {
	case ch <- e:
	default:
	}
}
