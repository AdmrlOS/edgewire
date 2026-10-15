// Package session runs the EdgeWire protocol over a PathConn: QUIC with an
// ephemeral self-signed TLS identity, hybrid Auth on the control stream,
// target streams and datagram flows.
package session

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/path"
)

// LibVersion is sent in Hello.
const LibVersion = "edgewire-go/0.1.0"

// ErrorCode is the QUIC application error code (RFC section 8).
type ErrorCode uint8

const (
	OK ErrorCode = iota
	GrantInvalid
	GrantExpired
	Revoked
	TargetDenied
	TargetUnreachable
	LimitExceeded
	NoPath
	AuthFailed
	Internal

	// Device-local rejection reasons, used in the ew.open reply (signal.OpenReply.Code).
	Busy        ErrorCode = 10 // device cannot take another session now
	Disabled    ErrorCode = 11 // EdgeWire is disabled on this device
	Unsupported ErrorCode = 12 // device does not support the requested scope/features
)

var codeNames = [...]string{"OK", "GRANT_INVALID", "GRANT_EXPIRED", "REVOKED", "TARGET_DENIED",
	"TARGET_UNREACHABLE", "LIMIT_EXCEEDED", "NO_PATH", "AUTH_FAILED", "INTERNAL",
	"BUSY", "DISABLED", "UNSUPPORTED"}

func (c ErrorCode) String() string {
	if int(c) < len(codeNames) {
		return codeNames[c]
	}
	return fmt.Sprintf("CODE_%d", uint8(c))
}

// reasonFor is the text sent to the peer in a QUIC close frame. It is fixed
// per code so internal error text (paths, addresses, library errors) never
// leaves the host; the detail goes to the log.
func reasonFor(c ErrorCode) string {
	if c == OK {
		return ""
	}
	return strings.ToLower(c.String())
}

// Error is returned for protocol-level failures.
type Error struct {
	Code   ErrorCode
	Reason string
}

func (e *Error) Error() string {
	if e.Reason == "" {
		return "edgewire: " + e.Code.String()
	}
	return "edgewire: " + e.Code.String() + ": " + e.Reason
}

// EventType enumerates session events (RFC 7.5).
type EventType int

const (
	EventPathChanged EventType = iota
	EventDegraded
	EventGrantRenewed
	EventExpiring // the device asks the client to renew
	EventRevoked
	EventClosed
)

// Event is delivered on Session.Events. Slow consumers lose events, except
// that Closed is always delivered last before the channel closes.
type Event struct {
	Type   EventType
	Path   path.Info
	Code   ErrorCode
	Reason string
}

// Stats is a point-in-time view.
type Stats struct {
	Path          path.Info
	RTT           time.Duration
	OpenStreams   int64
	TotalStreams  uint64
	Flows         int
	BytesTx       map[path.Kind]uint64 // wire bytes, local view
	BytesRx       map[path.Kind]uint64
	PeerLib       string
	PeerBytesTx   uint64 // total reported by the peer's Stats message
	PeerBytesRx   uint64
	DatagramsSent uint64
	DatagramsRecv uint64

	// PriorityBytes counts payload bytes this side passed to QUIC per
	// priority (streams and flows, plus the control stream as Critical).
	PriorityBytes map[Priority]uint64
	// SchedContended counts scheduler grants made while more than one
	// writer was competing; it stays 0 for a session with a single writer.
	SchedContended uint64
	// DatagramsDropped counts flow datagrams discarded because their
	// priority budget did not come up within 25 ms.
	DatagramsDropped uint64
	// FECFlows is the number of open flows running FEC. FECRecovered
	// counts received datagrams rebuilt from parity, FECLost received
	// datagrams that could not be (given up after the reorder window),
	// FECParitySent parity datagrams sent.
	FECFlows      int
	FECRecovered  uint64
	FECLost       uint64
	FECParitySent uint64
}

// Flow is an unreliable datagram flow bound to a UDP target.
type Flow interface {
	ID() uint64
	Send(p []byte) error
	Recv(ctx context.Context) ([]byte, error)
	Close() error
}

// Session is one authenticated EdgeWire connection.
type Session interface {
	// OpenStream opens a reliable stream to a target (client side).
	// Options: WithPriority.
	OpenStream(ctx context.Context, target string, opts ...StreamOption) (net.Conn, error)
	// AcceptStream returns the next authorised stream (device side). The
	// returned conn is acknowledged on first Read/Write; call Reject to
	// refuse it instead.
	AcceptStream(ctx context.Context) (net.Conn, string, error)
	// OpenFlow binds a datagram flow (client side). Options: WithPriority,
	// WithFEC.
	OpenFlow(ctx context.Context, target string, opts ...FlowOption) (Flow, error)
	AcceptFlow(ctx context.Context) (*FlowRequest, error)
	// RenewGrant sends a renewed grant on the control stream (client side)
	// and waits for the device's verdict.
	RenewGrant(ctx context.Context, sg grant.SignedGrant) error
	Ping(ctx context.Context) (time.Duration, error)
	Grant() *grant.Grant
	Path() path.Info
	Stats() Stats
	Events() <-chan Event
	// TLS returns the negotiated TLS state (group, ALPN).
	TLS() tls.ConnectionState
	Close(code ErrorCode, reason string) error
	// Revoke notifies the peer then closes with REVOKED (device side).
	Revoke(reason string) error
	// Done is closed when the session has ended.
	Done() <-chan struct{}
}
