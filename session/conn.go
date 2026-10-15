package session

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
	"github.com/AdmrlOS/edgewire/path"
	"github.com/quic-go/quic-go"
)

// Config is everything needed to run one session over an established path.
type Config struct {
	Key    *identity.Keypair // this side's identity; must match the grant
	Signed grant.SignedGrant
	Grant  *grant.Grant // decoded (and, on the device, verified) form of Signed
	// Compatibility must match the explicit policy used to verify Grant.
	Compatibility grant.CompatibilityPolicy
	// Path is the packet transport. The session owns it and closes it.
	Path path.PathConn
	// Meter, if set, supplies byte counts for Stats.
	Meter *path.MeterConn

	// Device side only.
	Allow       func(target string) bool                      // nil denies everything
	VerifyRenew func(grant.SignedGrant) (*grant.Grant, error) // nil rejects renewals

	Curves           []tls.CurveID // default DefaultClientCurves / DefaultServerCurves
	HandshakeTimeout time.Duration // default 15s
	Now              func() time.Time
	Logger           *slog.Logger
	// OnClose runs once after the connection is gone (stop meters, close
	// signaler, ICE agents).
	OnClose []func()

	// legacyFlows makes a device behave like one that predates FEC and
	// flow priorities, for compatibility tests.
	legacyFlows bool
}

// Conn implements Session.
type Conn struct {
	cfg    Config
	role   identity.Role
	q      *quic.Conn
	tr     *quic.Transport
	ctrl   *quic.Stream
	wmu    sync.Mutex // serialises control-stream writes
	log    *slog.Logger
	params grant.Params

	gmu sync.RWMutex
	g   *grant.Grant
	gch chan struct{} // closed and replaced when the grant is renewed

	events  chan Event
	emu     sync.Mutex
	evClose bool

	done     chan struct{}
	closeOne sync.Once
	closeErr error

	accepted chan *Stream
	flowReqs chan *FlowRequest

	fmu     sync.Mutex
	flows   map[uint64]*flow
	waiters map[uint64]chan FlowResult // client: pending FlowOpen
	// device: flow ids handed to the application but not yet answered
	pendingFlows map[uint64]struct{}
	nextID       atomic.Uint64
	pings        map[uint64]chan struct{}
	pingSeq      uint64
	renewCh      chan Notice

	open        atomic.Int64
	revokedSeen atomic.Bool
	ctrlDropped atomic.Uint64 // inbound control messages dropped by the rate cap
	total       atomic.Uint64
	dgSent      atomic.Uint64
	dgRecv      atomic.Uint64
	fecRecov    atomic.Uint64
	fecLost     atomic.Uint64
	fecParity   atomic.Uint64
	fecFlows    atomic.Int64
	sched       *sched
	ctrlEnt     schedEntry
	peerLib     atomic.Value // string
	peerStats   atomic.Value // PeerStats
	tlsState    tls.ConnectionState
}

func (c *Config) qconfig(p grant.Params) *quic.Config {
	hs := c.HandshakeTimeout
	if hs == 0 {
		hs = 15 * time.Second
	}
	connInit := p.StreamWindowInit * 4
	if connInit > p.ConnWindowMax {
		connInit = p.ConnWindowMax
	}
	return &quic.Config{
		HandshakeIdleTimeout:           hs,
		MaxIdleTimeout:                 p.MaxIdleTimeout,
		KeepAlivePeriod:                p.KeepAlive,
		InitialStreamReceiveWindow:     p.StreamWindowInit,
		MaxStreamReceiveWindow:         p.StreamWindowMax,
		InitialConnectionReceiveWindow: connInit,
		MaxConnectionReceiveWindow:     p.ConnWindowMax,
		MaxIncomingStreams:             p.MaxIncomingStreams + 1, // +1: the control stream is a bidirectional stream too
		MaxIncomingUniStreams:          -1,
		EnableDatagrams:                true,
	}
}

func newConn(cfg Config, role identity.Role) (*Conn, error) {
	if cfg.Key == nil || cfg.Grant == nil || cfg.Path == nil {
		return nil, errors.New("session: key, grant and path are required")
	}
	want := cfg.Grant.ClientPub
	if role == identity.RoleDevice {
		want = cfg.Grant.DevicePub
	}
	if !cfg.Key.Public().Equal(want) {
		return nil, &Error{GrantInvalid, "local key does not match grant " + string(role) + "_pub"}
	}
	p, err := cfg.Grant.Params()
	if err != nil {
		return nil, &Error{GrantInvalid, err.Error()}
	}
	lg := cfg.Logger
	if lg == nil {
		lg = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	c := &Conn{cfg: cfg, role: role, log: lg.With("sid", cfg.Grant.SID, "role", string(role)), params: p, g: cfg.Grant,
		gch: make(chan struct{}), events: make(chan Event, 64), done: make(chan struct{}),
		accepted: make(chan *Stream, 64), flowReqs: make(chan *FlowRequest, 16),
		flows: map[uint64]*flow{}, pendingFlows: map[uint64]struct{}{}, waiters: map[uint64]chan FlowResult{}, pings: map[uint64]chan struct{}{},
		renewCh: make(chan Notice, 1)}
	c.sched = newSched(c.done)
	c.ctrlEnt = schedEntry{w: Critical.Weight()}
	c.peerLib.Store("")
	c.peerStats.Store(PeerStats{})
	return c, nil
}

// Dial runs the client side: QUIC dial, control stream, Auth exchange.
func Dial(ctx context.Context, cfg Config) (*Conn, error) {
	c, err := newConn(cfg, identity.RoleClient)
	if err != nil {
		_ = cfg.Path.Close()
		return nil, err
	}
	tc, rec, err := newTLS(false, ALPNFor(cfg.Grant.Scope), cfg.Curves)
	if err != nil {
		c.abort()
		return nil, err
	}
	c.tr = &quic.Transport{Conn: cfg.Path}
	q, err := c.tr.Dial(ctx, path.VirtualRemote(), tc, cfg.qconfig(c.params))
	if err != nil {
		c.abort()
		return nil, fmt.Errorf("session: quic dial: %w", err)
	}
	c.q = q
	hctx, cancel := c.handshakeCtx(ctx)
	defer cancel()
	if c.ctrl, err = q.OpenStreamSync(hctx); err != nil {
		c.fail(Internal, err)
		return nil, err
	}
	if c.tlsState, err = c.authenticate(hctx, q, c.ctrl, rec, true); err != nil {
		c.failAuth(err)
		return nil, err
	}
	c.start()
	return c, nil
}

// maxPreAuth bounds the QUIC connections the device holds open while waiting
// for their Auth message. Extras are refused immediately.
const maxPreAuth = 8

// Listen runs the device side: accept QUIC connections, read each one's Auth
// from its control stream, and keep the first that authenticates. A connection
// that fails Auth is dropped on its own and does not end the session attempt:
// anyone who can reach the nominated address could otherwise kill the session
// with one bogus handshake before the real client got in. The listener closes
// once a client has authenticated; the HandshakeTimeout bounds the whole wait.
func Listen(ctx context.Context, cfg Config) (*Conn, error) {
	c, err := newConn(cfg, identity.RoleDevice)
	if err != nil {
		_ = cfg.Path.Close()
		return nil, err
	}
	tc, rec, err := newTLS(true, ALPNFor(cfg.Grant.Scope), cfg.Curves)
	if err != nil {
		c.abort()
		return nil, err
	}
	c.tr = &quic.Transport{Conn: cfg.Path}
	ln, err := c.tr.Listen(tc, cfg.qconfig(c.params))
	if err != nil {
		c.abort()
		return nil, err
	}
	hctx, cancel := c.handshakeCtx(ctx)
	defer cancel()

	type won struct {
		q    *quic.Conn
		ctrl *quic.Stream
		tls  tls.ConnectionState
	}
	winner := make(chan won, 1)
	var (
		pmu         sync.Mutex
		pending     = map[*quic.Conn]struct{}{}
		closed      bool
		lastAuthErr error // reported if no client ever authenticates
	)
	drop := func(q *quic.Conn) {
		_ = q.CloseWithError(quic.ApplicationErrorCode(AuthFailed), reasonFor(AuthFailed))
		pmu.Lock()
		delete(pending, q)
		pmu.Unlock()
	}
	candidate := func(q *quic.Conn) {
		ctrl, err := q.AcceptStream(hctx)
		var st tls.ConnectionState
		if err == nil {
			st, err = c.authenticate(hctx, q, ctrl, rec, false)
		}
		if err != nil {
			c.log.Warn("dropping unauthenticated connection", "err", err)
			pmu.Lock()
			lastAuthErr = err
			pmu.Unlock()
			drop(q)
			return
		}
		pmu.Lock()
		delete(pending, q)
		if !closed {
			select {
			case winner <- won{q, ctrl, st}:
				pmu.Unlock()
				return
			default: // a concurrent candidate already won
			}
		}
		pmu.Unlock()
		_ = q.CloseWithError(quic.ApplicationErrorCode(Busy), reasonFor(Busy))
	}
	go func() {
		for {
			q, err := ln.Accept(hctx)
			if err != nil {
				return
			}
			pmu.Lock()
			if closed || len(pending) >= maxPreAuth {
				pmu.Unlock()
				_ = q.CloseWithError(quic.ApplicationErrorCode(Busy), reasonFor(Busy))
				continue
			}
			pending[q] = struct{}{}
			pmu.Unlock()
			go candidate(q)
		}
	}()
	var w won
	select {
	case w = <-winner:
	case <-hctx.Done():
		err = fmt.Errorf("session: quic accept: %w", context.Cause(hctx))
		pmu.Lock()
		if lastAuthErr != nil {
			err = lastAuthErr // the useful answer: something connected and failed Auth
		}
		pmu.Unlock()
	}
	pmu.Lock()
	closed = true
	for q := range pending {
		_ = q.CloseWithError(quic.ApplicationErrorCode(AuthFailed), reasonFor(AuthFailed))
	}
	pmu.Unlock()
	_ = ln.Close() // one session per Accept: later dials from the same peer are refused
	if err != nil {
		select { // a candidate that won just as the wait ended
		case w := <-winner:
			_ = w.q.CloseWithError(quic.ApplicationErrorCode(Busy), reasonFor(Busy))
		default:
		}
		c.abort()
		return nil, err
	}
	c.q, c.ctrl, c.tlsState = w.q, w.ctrl, w.tls
	c.start()
	return c, nil
}

func (c *Conn) handshakeCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	d := c.cfg.HandshakeTimeout
	if d == 0 {
		d = 15 * time.Second
	}
	// Auth must not hang forever on a peer that opens QUIC but never speaks.
	return context.WithTimeout(ctx, d)
}

// authenticate performs the section 7.3 exchange on one connection and
// returns its TLS state. The client speaks first. It never closes anything:
// the caller decides whether a failure ends the session or only this
// connection.
func (c *Conn) authenticate(ctx context.Context, q *quic.Conn, ctrl *quic.Stream, rec *spkiRec, first bool) (tls.ConnectionState, error) {
	st := q.ConnectionState().TLS
	local, _ := rec.spki()
	// The peer SPKI comes from this connection's own state: rec is shared by
	// every connection a listener accepts.
	var peer []byte
	if len(st.PeerCertificates) > 0 {
		peer = st.PeerCertificates[0].RawSubjectPublicKeyInfo
	}
	if len(peer) == 0 {
		return st, &Error{AuthFailed, "no peer certificate"}
	}
	exp, err := st.ExportKeyingMaterial(identity.AuthExporterLabel, []byte(c.cfg.Grant.SID), identity.ExporterLen)
	if err != nil {
		return st, err
	}
	in := identity.AuthInput{SID: c.cfg.Grant.SID, Grant: c.cfg.Signed.Grant, LocalSPKI: local, PeerSPKI: peer, Exporter: exp}
	mine := in
	mine.Role = c.role
	auth, err := identity.BuildAuth(c.cfg.Key, mine)
	if err != nil {
		return st, err
	}
	peerRole, peerPub := identity.RoleDevice, c.cfg.Grant.DevicePub
	if c.role == identity.RoleDevice {
		peerRole, peerPub = identity.RoleClient, c.cfg.Grant.ClientPub
	}
	stop := context.AfterFunc(ctx, func() { _ = ctrl.SetDeadline(time.Now()) })
	defer stop()
	defer ctrl.SetDeadline(time.Time{})
	send := func() error { return WriteFrame(ctrl, Msg{T: MsgAuth, Auth: &auth}) }
	recv := func() error {
		var m Msg
		if err := ReadFrame(ctrl, &m, maxCtrlMsg); err != nil {
			return err
		}
		if m.T != MsgAuth || m.Auth == nil {
			return errors.New("first control message is not auth")
		}
		return identity.VerifyAuth(*m.Auth, peerRole, peerPub, in)
	}
	steps := []func() error{send, recv}
	if !first {
		steps = []func() error{recv, send}
	}
	for _, s := range steps {
		if err := s(); err != nil {
			return st, &Error{AuthFailed, err.Error()}
		}
	}
	return st, nil
}

// failAuth closes the whole session after a failed authenticate (client side).
func (c *Conn) failAuth(err error) {
	code := Internal
	var e *Error
	if errors.As(err, &e) {
		code = e.Code
	}
	c.fail(code, err)
}

func (c *Conn) start() {
	if c.role == identity.RoleDevice {
		go c.acceptStreams()
	}
	go c.controlLoop()
	go c.datagramLoop()
	go c.expiryLoop()
	go c.watch()
	go c.forwardPathEvents()
	go c.statsLoop()
	_ = c.writeCtrl(Msg{T: MsgHello, Hello: &Hello{LibVersion: LibVersion}})
}

// abort tears down before a QUIC connection exists.
func (c *Conn) abort() {
	c.closeOne.Do(func() { c.finish(OK, "") })
}

// fail closes the connection with a code during or after setup.
func (c *Conn) fail(code ErrorCode, err error) {
	c.closeOne.Do(func() {
		reason := ""
		if err != nil {
			reason = err.Error()
		}
		if c.q != nil {
			// The peer gets a fixed string; err.Error() may carry paths or
			// internals and stays in the log and the local Closed event.
			c.log.Warn("closing session", "code", code, "err", reason)
			_ = c.q.CloseWithError(quic.ApplicationErrorCode(code), reasonFor(code))
		}
		c.finish(code, reason)
	})
}

func (c *Conn) finish(code ErrorCode, reason string) {
	c.emit(Event{Type: EventClosed, Code: code, Reason: reason})
	c.emu.Lock()
	c.evClose = true
	close(c.events)
	c.emu.Unlock()
	if c.tr != nil {
		_ = c.tr.Close()
	}
	_ = c.cfg.Path.Close()
	close(c.done)
	for _, f := range c.cfg.OnClose {
		f()
	}
}

// Close ends the session with code and reason, visible to the peer.
func (c *Conn) Close(code ErrorCode, reason string) error {
	c.closeOne.Do(func() {
		if c.q != nil {
			c.closeErr = c.q.CloseWithError(quic.ApplicationErrorCode(code), reason)
		}
		c.finish(code, reason)
	})
	<-c.done
	return c.closeErr
}

// revokeNoticeWait bounds how long Revoke gives the courtesy notice.
const revokeNoticeWait = time.Second

// Revoke ends the session with REVOKED. The notice on the control stream is
// best effort and bounded: a peer that has stopped reading would otherwise
// hold the control-stream write (and with it the revocation) for the full
// write deadline. The close code carries the verdict regardless, and the
// peer reports EventRevoked from it. The notice cannot follow the close (the
// stream dies with the connection), so it is tried first, off wmu's critical
// path, and abandoned after revokeNoticeWait.
func (c *Conn) Revoke(reason string) error {
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_ = c.writeCtrlWithin(Msg{T: MsgNotice, Notice: &Notice{Kind: NoticeRevoked, Reason: reason}}, revokeNoticeWait)
	}()
	select {
	case <-sent:
	case <-time.After(revokeNoticeWait):
	}
	return c.Close(Revoked, reason)
}

// watch converts a remote close into the local Closed event.
func (c *Conn) watch() {
	<-c.q.Context().Done()
	c.closeOne.Do(func() {
		code, reason := Internal, ""
		var ae *quic.ApplicationError
		var ti *quic.IdleTimeoutError
		switch err := context.Cause(c.q.Context()); {
		case errors.As(err, &ae):
			code, reason = Internal, ae.ErrorMessage
			if uint64(ae.ErrorCode) <= uint64(Unsupported) {
				code = ErrorCode(ae.ErrorCode) // #nosec G115 -- range checked above
			}
		case errors.As(err, &ti):
			code, reason = NoPath, "idle timeout"
		default:
			reason = fmt.Sprint(err)
		}
		if code == Revoked && !c.revokedSeen.Swap(true) {
			c.emit(Event{Type: EventRevoked, Reason: reason})
		}
		c.finish(code, reason)
	})
}

func (c *Conn) emit(e Event) {
	c.emu.Lock()
	defer c.emu.Unlock()
	if c.evClose {
		return
	}
	if e.Type == EventClosed {
		// Closed must not be lost: make room if the buffer is full.
		for len(c.events) == cap(c.events) {
			<-c.events
		}
	}
	select {
	case c.events <- e:
	default:
	}
}

func (c *Conn) forwardPathEvents() {
	for {
		select {
		case e, ok := <-c.cfg.Path.Events():
			if !ok {
				return
			}
			t := EventPathChanged
			if e.Type == path.EventDegraded {
				t = EventDegraded
			}
			c.emit(Event{Type: t, Path: e.Info, Reason: e.Reason})
		case <-c.done:
			return
		}
	}
}

func (c *Conn) writeCtrl(m Msg) error { return c.writeCtrlWithin(m, 10*time.Second) }

func (c *Conn) writeCtrlWithin(m Msg, d time.Duration) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	dl := time.Now().Add(d)
	_ = c.ctrl.SetWriteDeadline(dl)
	// The control stream is always Critical so pings, renewals and
	// revocations are not queued behind bulk data.
	return WriteFrame(ctrlWriter{c, dl}, m)
}

type ctrlWriter struct {
	c  *Conn
	dl time.Time
}

func (w ctrlWriter) Write(b []byte) (int, error) {
	return w.c.sched.write(&w.c.ctrlEnt, Critical, b, w.c.ctrl.Write, nil, func() time.Time { return w.dl })
}

// maxCtrlPerSec caps inbound control messages: a peer that floods pings or
// stats would otherwise make us spend a write and a lock on each.
const maxCtrlPerSec = 100

// ctrlLimiter is a one-second fixed window.
type ctrlLimiter struct {
	start time.Time
	n     int
}

func (l *ctrlLimiter) allow(now time.Time) bool {
	if now.Sub(l.start) >= time.Second || now.Before(l.start) {
		l.start, l.n = now, 0
	}
	l.n++
	return l.n <= maxCtrlPerSec
}

func (c *Conn) controlLoop() {
	var lim ctrlLimiter
	for {
		var m Msg
		if err := ReadFrame(c.ctrl, &m, maxCtrlMsg); err != nil {
			// A peer close surfaces here a moment before the connection
			// context ends; let watch() report the real close code.
			select {
			case <-c.q.Context().Done():
			case <-time.After(time.Second):
				c.fail(Internal, fmt.Errorf("control stream: %w", err))
			}
			return
		}
		if !lim.allow(time.Now()) {
			c.ctrlDropped.Add(1)
			continue
		}
		c.handleCtrl(m)
	}
}

func (c *Conn) handleCtrl(m Msg) {
	switch m.T {
	case MsgHello:
		if m.Hello != nil {
			c.peerLib.Store(m.Hello.LibVersion)
		}
	case MsgPing:
		_ = c.writeCtrl(Msg{T: MsgPong, Seq: m.Seq})
	case MsgPong:
		c.fmu.Lock()
		if ch, ok := c.pings[m.Seq]; ok {
			close(ch)
			delete(c.pings, m.Seq)
		}
		c.fmu.Unlock()
	case MsgStats:
		if m.Stats != nil {
			c.peerStats.Store(*m.Stats)
		}
	case MsgRenew:
		c.handleRenew(m)
	case MsgFlowOpen:
		if c.role == identity.RoleDevice && m.FlowOpen != nil {
			c.handleFlowOpen(*m.FlowOpen)
		}
	case MsgFlowResult:
		if m.FlowResult != nil {
			c.fmu.Lock()
			ch := c.waiters[m.FlowResult.FlowID]
			delete(c.waiters, m.FlowResult.FlowID)
			c.fmu.Unlock()
			if ch != nil {
				ch <- *m.FlowResult
			}
		}
	case MsgFlowClose:
		c.fmu.Lock()
		if f := c.flows[m.FlowID]; f != nil {
			delete(c.flows, m.FlowID)
			f.shut()
		}
		c.fmu.Unlock()
	case MsgNotice:
		if m.Notice == nil {
			return
		}
		switch m.Notice.Kind {
		case NoticeRevoked:
			c.revokedSeen.Store(true)
			c.emit(Event{Type: EventRevoked, Reason: m.Notice.Reason})
		case NoticeExpiring:
			c.emit(Event{Type: EventExpiring})
		case NoticeRenewed, NoticeRenewDenied:
			select {
			case c.renewCh <- *m.Notice:
			default:
			}
		}
	}
}

func (c *Conn) handleRenew(m Msg) {
	if c.role != identity.RoleDevice || m.Renew == nil {
		return
	}
	// The peer is told a fixed reason; the verifier's error (kid, key and
	// bounds details) stays in our log.
	deny := func(why string) {
		c.log.Warn("renewal denied", "why", why)
		_ = c.writeCtrl(Msg{T: MsgNotice, Notice: &Notice{Kind: NoticeRenewDenied, Reason: "renewal denied"}})
	}
	if c.cfg.VerifyRenew == nil {
		deny("renewal not supported")
		return
	}
	ng, err := c.cfg.VerifyRenew(*m.Renew)
	if err != nil {
		deny(err.Error())
		return
	}
	c.gmu.Lock()
	err = grant.CheckRenewal(c.g, ng)
	if err == nil {
		c.g = ng
		close(c.gch)
		c.gch = make(chan struct{})
	}
	c.gmu.Unlock()
	if err != nil {
		deny(err.Error())
		return
	}
	c.emit(Event{Type: EventGrantRenewed})
	_ = c.writeCtrl(Msg{T: MsgNotice, Notice: &Notice{Kind: NoticeRenewed}})
}

// RenewGrant sends a renewed grant to the device and waits for its verdict.
// The client's own view of the grant is updated on success.
func (c *Conn) RenewGrant(ctx context.Context, sg grant.SignedGrant) error {
	ng, err := sg.DecodeWithPolicy(c.cfg.Compatibility)
	if err != nil {
		return err
	}
	if err := grant.CheckRenewal(c.Grant(), ng); err != nil {
		return err
	}
	select { // drop any stale verdict
	case <-c.renewCh:
	default:
	}
	if err := c.writeCtrl(Msg{T: MsgRenew, Renew: &sg}); err != nil {
		return err
	}
	select {
	case n := <-c.renewCh:
		if n.Kind != NoticeRenewed {
			return &Error{GrantInvalid, n.Reason}
		}
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return net.ErrClosed
	}
	c.gmu.Lock()
	c.g = ng
	close(c.gch)
	c.gch = make(chan struct{})
	c.gmu.Unlock()
	c.emit(Event{Type: EventGrantRenewed})
	return nil
}

// expiryLoop closes the session at grant expiry, tracking renewals, and asks
// the client to renew two thirds of the way through the TTL.
func (c *Conn) expiryLoop() {
	notified := int64(0)
	for {
		g, ch := c.Grant(), c.grantChanged()
		exp := time.Unix(g.EXP, 0)
		timers := []*time.Timer{time.NewTimer(time.Until(exp))}
		var warn <-chan time.Time
		if c.role == identity.RoleDevice && notified != g.EXP {
			at := time.Unix(g.NBF, 0).Add(time.Duration(g.EXP-g.NBF) * time.Second * 2 / 3)
			t := time.NewTimer(time.Until(at))
			timers = append(timers, t)
			warn = t.C
		}
		select {
		case <-timers[0].C:
			_ = c.Close(GrantExpired, "grant expired")
			return
		case <-warn:
			notified = g.EXP
			_ = c.writeCtrl(Msg{T: MsgNotice, Notice: &Notice{Kind: NoticeExpiring}})
		case <-ch:
		case <-c.done:
			for _, t := range timers {
				t.Stop()
			}
			return
		}
		for _, t := range timers {
			t.Stop()
		}
	}
}

func (c *Conn) grantChanged() <-chan struct{} {
	c.gmu.RLock()
	defer c.gmu.RUnlock()
	return c.gch
}

func (c *Conn) statsLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s := c.Stats()
			var tx, rx uint64
			for _, v := range s.BytesTx {
				tx += v
			}
			for _, v := range s.BytesRx {
				rx += v
			}
			_ = c.writeCtrl(Msg{T: MsgStats, Stats: &PeerStats{BytesTx: tx, BytesRx: rx, Streams: s.TotalStreams}})
		case <-c.done:
			return
		}
	}
}

// Ping measures control-stream round trip time.
func (c *Conn) Ping(ctx context.Context) (time.Duration, error) {
	ch := make(chan struct{})
	c.fmu.Lock()
	c.pingSeq++
	seq := c.pingSeq
	c.pings[seq] = ch
	c.fmu.Unlock()
	start := time.Now()
	if err := c.writeCtrl(Msg{T: MsgPing, Seq: seq}); err != nil {
		return 0, err
	}
	select {
	case <-ch:
		return time.Since(start), nil
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-c.done:
		return 0, net.ErrClosed
	}
}

// Grant returns the current grant.
func (c *Conn) Grant() *grant.Grant {
	c.gmu.RLock()
	defer c.gmu.RUnlock()
	return c.g
}

func (c *Conn) Path() path.Info {
	i := c.cfg.Path.Path()
	if c.q != nil {
		i.RTT = c.q.ConnectionStats().SmoothedRTT
	}
	return i
}

func (c *Conn) Events() <-chan Event     { return c.events }
func (c *Conn) Done() <-chan struct{}    { return c.done }
func (c *Conn) TLS() tls.ConnectionState { return c.tlsState }

// Stats returns counters; byte counts need Config.Meter.
func (c *Conn) Stats() Stats {
	s := Stats{Path: c.Path(), OpenStreams: c.open.Load(), TotalStreams: c.total.Load(),
		DatagramsSent: c.dgSent.Load(), DatagramsRecv: c.dgRecv.Load(), PeerLib: c.peerLib.Load().(string),
		BytesTx: map[path.Kind]uint64{}, BytesRx: map[path.Kind]uint64{}}
	if c.q != nil {
		s.RTT = c.q.ConnectionStats().SmoothedRTT
	}
	if m := c.cfg.Meter; m != nil {
		for _, k := range path.Kinds {
			s.BytesTx[k], s.BytesRx[k] = m.Bytes(k, true), m.Bytes(k, false)
		}
	}
	s.PriorityBytes = c.sched.byPriority()
	s.SchedContended = c.sched.contended.Load()
	s.DatagramsDropped = c.sched.dgDropped.Load()
	s.FECFlows = int(c.fecFlows.Load())
	s.FECRecovered, s.FECLost, s.FECParitySent = c.fecRecov.Load(), c.fecLost.Load(), c.fecParity.Load()
	ps := c.peerStats.Load().(PeerStats)
	s.PeerBytesTx, s.PeerBytesRx = ps.BytesTx, ps.BytesRx
	c.fmu.Lock()
	s.Flows = len(c.flows)
	c.fmu.Unlock()
	return s
}
