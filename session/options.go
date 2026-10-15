package session

import (
	"fmt"
	"time"
)

// StreamOption configures OpenStream.
type StreamOption interface{ applyStream(*streamOpts) }

// FlowOption configures OpenFlow.
type FlowOption interface{ applyFlow(*flowOpts) }

type streamOpts struct{ prio Priority }

type flowOpts struct {
	prio Priority
	fec  *FECParams
}

// PriorityOption is returned by WithPriority; it is both a StreamOption and
// a FlowOption.
type PriorityOption struct{ p Priority }

// WithPriority sets the sender-side scheduling priority of a stream or
// flow. The default is Normal. The priority is also sent to the device so
// its replies on the same stream or flow are scheduled the same way.
func WithPriority(p Priority) PriorityOption { return PriorityOption{p} }

func (o PriorityOption) applyStream(s *streamOpts) { s.prio = o.p }
func (o PriorityOption) applyFlow(f *flowOpts)     { f.prio = o.p }

type fecOption struct{ p FECParams }

// WithFEC enables forward error correction on a datagram flow. The device
// must support it; if it does not, the flow silently runs without FEC (the
// old datagram format) and Stats.FECFlows does not count it.
func WithFEC(p FECParams) FlowOption { return fecOption{p} }

func (o fecOption) applyFlow(f *flowOpts) { p := o.p; f.fec = &p }

func buildStreamOpts(opts []StreamOption) (streamOpts, error) {
	o := streamOpts{prio: Normal}
	for _, x := range opts {
		if x != nil {
			x.applyStream(&o)
		}
	}
	if o.prio >= numPriorities {
		return o, fmt.Errorf("session: invalid priority %d", uint8(o.prio))
	}
	return o, nil
}

func buildFlowOpts(opts []FlowOption) (flowOpts, error) {
	o := flowOpts{prio: Normal}
	for _, x := range opts {
		if x != nil {
			x.applyFlow(&o)
		}
	}
	if o.prio >= numPriorities {
		return o, fmt.Errorf("session: invalid priority %d", uint8(o.prio))
	}
	if o.fec != nil {
		if err := o.fec.validate(); err != nil {
			return o, err
		}
	}
	return o, nil
}

// wirePrio maps a priority to its StreamOpen/FlowOpen field: 0 means
// "not stated" (Normal), 1..4 are Low..Critical.
func wirePrio(p Priority) uint8 {
	if p == Normal {
		return 0
	}
	return uint8(p) + 1
}

func fromWirePrio(v uint8) Priority {
	if v == 0 || v > numPriorities {
		return Normal
	}
	return Priority(v - 1)
}

// peerPrio is the priority we apply to our replies on a stream or flow the
// peer opened. The peer chooses it, so it is clamped to High: Critical is
// reserved for the control stream, where pings, renewals and revocations must
// not queue behind bulk data, and a peer must not be able to claim that
// share for its own traffic.
func peerPrio(v uint8) Priority {
	return min(fromWirePrio(v), High)
}

const defaultFECWindow = 20 * time.Millisecond
