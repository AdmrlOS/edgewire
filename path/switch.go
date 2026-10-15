package path

import (
	"net"
	"sync"
	"time"
)

// SwitchConn lets the PathConn under QUIC be replaced while QUIC keeps its
// connection (the remote address QUIC sees is fixed). The ICE restart test
// showed ice.Conn survives Agent.Restart, so the switch is used for the NATS
// fallback and for any future path replacement.
type SwitchConn struct {
	mu     sync.Mutex
	cur    PathConn
	rd     time.Time
	wd     time.Time
	closed bool
	events chan Event
	done   chan struct{}
}

// NewSwitch starts with cur.
func NewSwitch(cur PathConn) *SwitchConn {
	s := &SwitchConn{events: make(chan Event, 32), done: make(chan struct{})}
	s.install(cur)
	return s
}

func (s *SwitchConn) install(c PathConn) {
	s.cur = c
	go func() {
		for e := range c.Events() {
			select {
			case s.events <- e:
			default:
			}
		}
	}()
}

// Swap replaces the underlying conn; the caller closes the old one. A blocked reader
// is woken by an expired read deadline on the old conn and retries on the new.
func (s *SwitchConn) Swap(next PathConn) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = next.Close()
		return
	}
	old := s.cur
	s.install(next)
	_ = next.SetReadDeadline(s.rd)
	_ = next.SetWriteDeadline(s.wd)
	s.mu.Unlock()
	_ = old.SetReadDeadline(time.Unix(1, 0))
	select {
	case s.events <- Event{Type: EventPathChanged, Info: next.Path()}:
	default:
	}
}

// Notify delivers an event on the switch's event channel, for transitions
// the owner knows about but the underlying conns do not report (the NATS
// fallback is a Degraded event with the reason).
func (s *SwitchConn) Notify(e Event) {
	select {
	case s.events <- e:
	default:
	}
}

func (s *SwitchConn) current() PathConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur
}

func (s *SwitchConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		c := s.current()
		n, a, err := c.ReadFrom(b)
		if err == nil {
			return n, a, nil
		}
		s.mu.Lock()
		swapped, closed := s.cur != c, s.closed
		s.mu.Unlock()
		if closed {
			return 0, nil, net.ErrClosed
		}
		if !swapped {
			return 0, nil, err
		}
	}
}

func (s *SwitchConn) WriteTo(b []byte, a net.Addr) (int, error) {
	for i := 0; ; i++ {
		c := s.current()
		n, err := c.WriteTo(b, a)
		if err == nil || i > 0 {
			return n, err
		}
		if s.current() == c {
			return n, err
		}
	}
}

func (s *SwitchConn) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	c := s.cur
	s.mu.Unlock()
	close(s.done)
	return c.Close()
}

func (s *SwitchConn) LocalAddr() net.Addr  { return virtualLocal }
func (s *SwitchConn) Path() Info           { return s.current().Path() }
func (s *SwitchConn) Events() <-chan Event { return s.events }

func (s *SwitchConn) SetDeadline(t time.Time) error {
	_ = s.SetWriteDeadline(t)
	return s.SetReadDeadline(t)
}

func (s *SwitchConn) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.rd = t
	c := s.cur
	s.mu.Unlock()
	return c.SetReadDeadline(t)
}

func (s *SwitchConn) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.wd = t
	c := s.cur
	s.mu.Unlock()
	return c.SetWriteDeadline(t)
}
