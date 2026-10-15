package session

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/AdmrlOS/edgewire/identity"
)

const (
	maxFlows = 1024
	// maxFlowID is the first id a QUIC varint cannot carry.
	maxFlowID = 1 << 62
)

type flow struct {
	c    *Conn
	id   uint64
	in   chan []byte
	done chan struct{}
	once sync.Once

	prio Priority
	ent  schedEntry

	// FEC state. A client flow that asked for FEC cannot tell how to parse
	// incoming datagrams until the device's flow_result says whether it
	// agreed, so datagrams that race ahead of it wait in pending.
	fmu     sync.Mutex
	pending [][]byte
	waiting bool
	tx      *fecTx
	rx      *fecRx
}

const maxPendingDatagrams = 64

func (f *flow) ID() uint64 { return f.id }

func (f *flow) shut() {
	f.once.Do(func() {
		close(f.done)
		f.fmu.Lock()
		rx := f.rx
		f.fmu.Unlock()
		if rx != nil {
			rx.close()
			f.c.fecFlows.Add(-1)
		}
	})
}

func (f *flow) Send(p []byte) error {
	select {
	case <-f.done:
		return net.ErrClosed
	default:
	}
	t, ok := f.c.sched.admitDatagram(&f.ent, f.prio, len(p), f.done)
	defer t.end()
	if !ok {
		return nil // over budget: dropped like UDP under congestion
	}
	f.fmu.Lock()
	tx := f.tx
	f.fmu.Unlock()
	if tx != nil {
		err := tx.send(f.id, p, f.c.q.SendDatagram, func() { f.c.fecParity.Add(1) })
		if err == nil {
			f.c.dgSent.Add(1)
		}
		return err
	}
	b := appendVarint(make([]byte, 0, len(p)+8), f.id)
	if err := f.c.q.SendDatagram(append(b, p...)); err != nil {
		return err
	}
	f.c.dgSent.Add(1)
	return nil
}

// enableFEC switches the flow to the FEC datagram format and delivers any
// datagrams that arrived before the format was known.
func (f *flow) enableFEC(spec FECSpec, window time.Duration) error {
	coder, err := newCoder(spec.Coder, spec.K)
	if err != nil {
		return err
	}
	rx := newFECRx(spec.K, coder, window,
		func(p []byte) {
			select {
			case f.in <- p:
			default: // receiver too slow: drop, as UDP would
			}
		},
		func() { f.c.fecRecov.Add(1) }, func(n int) { f.c.fecLost.Add(uint64(n)) }) // #nosec G115 -- n > 0
	f.fmu.Lock()
	f.tx, f.rx = newFECTx(spec.K, coder), rx
	f.fmu.Unlock()
	f.c.fecFlows.Add(1)
	return nil
}

// resolve ends the waiting state once the device's verdict is known.
func (f *flow) resolve() {
	f.fmu.Lock()
	f.waiting = false
	pend := f.pending
	f.pending = nil
	f.fmu.Unlock()
	for _, b := range pend {
		f.onDatagram(b)
	}
}

// onDatagram handles a datagram body (flow id already stripped).
func (f *flow) onDatagram(b []byte) {
	f.fmu.Lock()
	if f.waiting {
		if len(f.pending) < maxPendingDatagrams {
			f.pending = append(f.pending, append([]byte(nil), b...))
		}
		f.fmu.Unlock()
		return
	}
	rx := f.rx
	f.fmu.Unlock()
	if rx != nil {
		if len(b) > 0 && b[0] == fecKindData {
			f.c.dgRecv.Add(1)
		}
		rx.frame(b)
		return
	}
	f.c.dgRecv.Add(1)
	select {
	case f.in <- b:
	default: // receiver too slow: drop, as UDP would
	}
}

func (f *flow) Recv(ctx context.Context) ([]byte, error) {
	select {
	case p := <-f.in:
		return p, nil
	case <-f.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (f *flow) Close() error {
	f.c.fmu.Lock()
	_, ok := f.c.flows[f.id]
	delete(f.c.flows, f.id)
	f.c.fmu.Unlock()
	f.shut()
	if ok {
		_ = f.c.writeCtrl(Msg{T: MsgFlowClose, FlowID: f.id})
	}
	return nil
}

func (c *Conn) newFlow(id uint64, p Priority) *flow {
	return &flow{c: c, id: id, in: make(chan []byte, 256), done: make(chan struct{}), prio: p, ent: schedEntry{w: p.Weight()}}
}

// OpenFlow binds a datagram flow to a UDP target (client side).
func (c *Conn) OpenFlow(ctx context.Context, target string, opts ...FlowOption) (Flow, error) {
	if c.role != identity.RoleClient {
		return nil, errors.New("session: OpenFlow is client side")
	}
	fo, err := buildFlowOpts(opts)
	if err != nil {
		return nil, err
	}
	id := c.nextID.Add(1)
	f := c.newFlow(id, fo.prio)
	open := FlowOpen{FlowID: id, Target: target, Prio: wirePrio(fo.prio)}
	if fo.fec != nil {
		f.waiting = true
		open.FEC = &FECSpec{K: fo.fec.Group, Coder: fo.fec.Coder}
	}
	ch := make(chan FlowResult, 1)
	c.fmu.Lock()
	c.flows[id] = f
	c.waiters[id] = ch
	c.fmu.Unlock()
	undo := func() {
		c.fmu.Lock()
		delete(c.flows, id)
		delete(c.waiters, id)
		c.fmu.Unlock()
	}
	if err := c.writeCtrl(Msg{T: MsgFlowOpen, FlowOpen: &open}); err != nil {
		undo()
		return nil, err
	}
	select {
	case r := <-ch:
		if !r.OK {
			undo()
			return nil, &Error{r.Code, "flow to " + target}
		}
		if fo.fec != nil {
			// Use FEC only if the device echoed exactly what we asked for;
			// a device that predates FEC ignores the field and keeps the
			// plain datagram format.
			if r.FEC != nil && r.FEC.K == fo.fec.Group && r.FEC.Coder == fo.fec.Coder {
				if err := f.enableFEC(*r.FEC, fo.fec.Window); err != nil {
					c.log.Warn("fec unavailable, flow runs plain", "flow", id, "err", err)
				}
			}
			f.resolve()
		}
		return f, nil
	case <-ctx.Done():
		undo()
		return nil, ctx.Err()
	case <-c.done:
		return nil, net.ErrClosed
	}
}

// FlowRequest is an authorised FlowOpen waiting for the device's decision.
type FlowRequest struct {
	Target string
	c      *Conn
	id     uint64
	prio   Priority
	fec    *FECSpec // set when the client asked for FEC and we can do it
	once   sync.Once
}

// Accept confirms the flow and returns it.
func (r *FlowRequest) Accept() (Flow, error) {
	var f *flow
	var err error
	r.once.Do(func() {
		f = r.c.newFlow(r.id, r.prio)
		res := &FlowResult{FlowID: r.id, OK: true}
		if r.fec != nil {
			if ferr := f.enableFEC(*r.fec, 0); ferr == nil {
				res.FEC = r.fec
			}
		}
		r.c.fmu.Lock()
		delete(r.c.pendingFlows, r.id)
		r.c.flows[r.id] = f
		r.c.fmu.Unlock()
		err = r.c.writeCtrl(Msg{T: MsgFlowResult, FlowResult: res})
	})
	if f == nil {
		return nil, errors.New("session: flow request already answered")
	}
	return f, err
}

// Reject refuses the flow.
func (r *FlowRequest) Reject(code ErrorCode) error {
	err := errors.New("session: flow request already answered")
	r.once.Do(func() {
		r.c.fmu.Lock()
		delete(r.c.pendingFlows, r.id)
		r.c.fmu.Unlock()
		err = r.c.writeCtrl(Msg{T: MsgFlowResult, FlowResult: &FlowResult{FlowID: r.id, Code: code}})
	})
	return err
}

func (c *Conn) handleFlowOpen(o FlowOpen) {
	deny := func(code ErrorCode) {
		_ = c.writeCtrl(Msg{T: MsgFlowResult, FlowResult: &FlowResult{FlowID: o.FlowID, Code: code}})
	}
	if c.cfg.Allow == nil || !c.cfg.Allow(o.Target) {
		deny(TargetDenied)
		return
	}
	// Flow ids are QUIC varints (62 bits). An id that does not fit could not
	// be addressed by datagrams, and one already open or still awaiting the
	// application's decision must not be reused: a second request would
	// replace the first in c.flows.
	c.fmu.Lock()
	_, open := c.flows[o.FlowID]
	_, pend := c.pendingFlows[o.FlowID]
	n := len(c.flows) + len(c.pendingFlows)
	ok := o.FlowID != 0 && o.FlowID < maxFlowID && !open && !pend && n < maxFlows
	if ok {
		c.pendingFlows[o.FlowID] = struct{}{}
	}
	c.fmu.Unlock()
	if !ok {
		deny(LimitExceeded)
		return
	}
	req := &FlowRequest{Target: o.Target, c: c, id: o.FlowID, prio: peerPrio(o.Prio)}
	if o.FEC != nil && !c.cfg.legacyFlows && o.FEC.K >= minFECGroup && o.FEC.K <= maxFECGroup {
		if o.FEC.Coder == "" {
			o.FEC.Coder = "xor"
		}
		if _, err := newCoder(o.FEC.Coder, o.FEC.K); err == nil {
			req.fec = o.FEC
		}
	}
	select {
	case c.flowReqs <- req:
	default:
		c.fmu.Lock()
		delete(c.pendingFlows, o.FlowID)
		c.fmu.Unlock()
		deny(LimitExceeded)
	}
}

// AcceptFlow returns the next authorised flow request (device side).
func (c *Conn) AcceptFlow(ctx context.Context) (*FlowRequest, error) {
	select {
	case r := <-c.flowReqs:
		return r, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, net.ErrClosed
	}
}

func (c *Conn) datagramLoop() {
	for {
		p, err := c.q.ReceiveDatagram(context.Background())
		if err != nil {
			return
		}
		id, n, err := readVarint(p)
		if err != nil {
			continue
		}
		c.fmu.Lock()
		f := c.flows[id]
		c.fmu.Unlock()
		if f == nil {
			continue
		}
		f.onDatagram(p[n:])
	}
}
