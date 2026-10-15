package session

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/edgewire/identity"
	"github.com/quic-go/quic-go"
)

// Stream is a data stream; it implements net.Conn plus half-close.
type Stream struct {
	qs     *quic.Stream
	c      *Conn
	target string

	ackOnce sync.Once
	ackErr  error
	server  bool
	closed  sync.Once

	prio Priority
	ent  schedEntry
	done chan struct{} // closed with the stream; wakes a Write waiting for budget
	wd   atomic.Int64  // write deadline, unix nanoseconds, 0 = none
}

func newStream(qs *quic.Stream, c *Conn, target string, server bool, p Priority) *Stream {
	return &Stream{qs: qs, c: c, target: target, server: server, prio: p,
		ent: schedEntry{w: p.Weight()}, done: make(chan struct{})}
}

func (s *Stream) writeDeadline() time.Time {
	if v := s.wd.Load(); v != 0 {
		return time.Unix(0, v)
	}
	return time.Time{}
}

type addr string

func (a addr) Network() string { return "edgewire" }
func (a addr) String() string  { return string(a) }

func (s *Stream) ack() error {
	if !s.server {
		return nil
	}
	s.ackOnce.Do(func() {
		s.ackErr = WriteFrame(s.qs, StreamResult{OK: true})
	})
	return s.ackErr
}

// Ack confirms the stream to the client (done implicitly on first I/O).
func (s *Stream) Ack() error { return s.ack() }

// Reject refuses the stream with code and closes it.
func (s *Stream) Reject(code ErrorCode) error {
	var err error
	s.ackOnce.Do(func() {
		s.ackErr = errors.New("session: stream rejected")
		err = WriteFrame(s.qs, StreamResult{OK: false, Code: code})
	})
	s.closeAll()
	return err
}

// Reject refuses a stream returned by AcceptStream.
func Reject(c net.Conn, code ErrorCode) error {
	if s, ok := c.(*Stream); ok {
		return s.Reject(code)
	}
	return c.Close()
}

func (s *Stream) Read(b []byte) (int, error) {
	if err := s.ack(); err != nil {
		return 0, err
	}
	return s.qs.Read(b)
}

func (s *Stream) Write(b []byte) (int, error) {
	if err := s.ack(); err != nil {
		return 0, err
	}
	return s.c.sched.write(&s.ent, s.prio, b, s.qs.Write, s.done, s.writeDeadline)
}

// CloseWrite finishes the send side, leaving the receive side open.
func (s *Stream) CloseWrite() error {
	if err := s.ack(); err != nil {
		return err
	}
	return s.qs.Close()
}

func (s *Stream) closeAll() {
	s.closed.Do(func() {
		_ = s.qs.Close()
		s.qs.CancelRead(0)
		close(s.done)
		s.c.open.Add(-1)
	})
}

// Close ends both directions.
func (s *Stream) Close() error { s.closeAll(); return nil }

func (s *Stream) LocalAddr() net.Addr               { return addr("edgewire-local") }
func (s *Stream) RemoteAddr() net.Addr              { return addr("edgewire:" + s.target) }
func (s *Stream) SetReadDeadline(t time.Time) error { return s.qs.SetReadDeadline(t) }

func (s *Stream) SetDeadline(t time.Time) error {
	s.setWD(t)
	return s.qs.SetDeadline(t)
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.setWD(t)
	return s.qs.SetWriteDeadline(t)
}

func (s *Stream) setWD(t time.Time) {
	if t.IsZero() {
		s.wd.Store(0)
		return
	}
	s.wd.Store(t.UnixNano())
}

// Priority is the sender-side scheduling priority of the stream.
func (s *Stream) Priority() Priority { return s.prio }

// OpenStream opens a reliable stream to target: one QUIC stream plus one
// round trip for the device's StreamResult.
func (c *Conn) OpenStream(ctx context.Context, target string, opts ...StreamOption) (net.Conn, error) {
	if c.role != identity.RoleClient {
		return nil, errors.New("session: OpenStream is client side")
	}
	so, err := buildStreamOpts(opts)
	if err != nil {
		return nil, err
	}
	qs, err := c.q.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { qs.CancelRead(0); qs.CancelWrite(0) })
	defer stop()
	fail := func(err error) (net.Conn, error) {
		qs.CancelRead(0)
		qs.CancelWrite(0)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := WriteFrame(qs, StreamOpen{Target: target, Prio: wirePrio(so.prio)}); err != nil {
		return fail(err)
	}
	var r StreamResult
	if err := ReadFrame(qs, &r, maxOpenMsg); err != nil {
		return fail(err)
	}
	if !r.OK {
		qs.CancelRead(0)
		_ = qs.Close()
		return nil, &Error{r.Code, "stream to " + target}
	}
	c.open.Add(1)
	c.total.Add(1)
	return newStream(qs, c, target, false, so.prio), nil
}

// acceptStreams reads StreamOpen off every new stream concurrently so a slow
// or hostile client cannot hold up the others.
func (c *Conn) acceptStreams() {
	for {
		qs, err := c.q.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go c.admitStream(qs)
	}
}

func (c *Conn) admitStream(qs *quic.Stream) {
	_ = qs.SetReadDeadline(time.Now().Add(10 * time.Second))
	var o StreamOpen
	if err := ReadFrame(qs, &o, maxOpenMsg); err != nil {
		qs.CancelRead(0)
		qs.CancelWrite(0)
		return
	}
	_ = qs.SetReadDeadline(time.Time{})
	reject := func(code ErrorCode) {
		_ = WriteFrame(qs, StreamResult{Code: code})
		_ = qs.Close()
		qs.CancelRead(0)
	}
	if c.cfg.Allow == nil || !c.cfg.Allow(o.Target) {
		reject(TargetDenied)
		return
	}
	s := newStream(qs, c, o.Target, true, peerPrio(o.Prio))
	c.open.Add(1)
	c.total.Add(1)
	select {
	case c.accepted <- s:
	case <-c.done:
		s.closeAll()
	}
}

// AcceptStream returns the next stream whose target passed authorisation.
func (c *Conn) AcceptStream(ctx context.Context) (net.Conn, string, error) {
	if c.role != identity.RoleDevice {
		return nil, "", errors.New("session: AcceptStream is device side")
	}
	select {
	case s := <-c.accepted:
		return s, s.target, nil
	case <-ctx.Done():
		return nil, "", ctx.Err()
	case <-c.done:
		return nil, "", net.ErrClosed
	}
}
