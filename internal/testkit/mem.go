package testkit

import (
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
)

// memConn is one end of an in-memory packet pipe that reports itself as a
// direct path. Packets are copied; a full queue drops like UDP.
type memConn struct {
	in     chan []byte
	peer   *memConn
	done   chan struct{}
	once   sync.Once
	mu     sync.Mutex
	rd     time.Time
	wake   chan struct{}
	events chan path.Event
}

// MemPair returns two cross-connected PathConns (client, device) with no
// sockets and no ICE, so session tests exercise only the protocol.
func MemPair(t testing.TB) (cli, dev path.PathConn) {
	a, b := newMem(), newMem()
	a.peer, b.peer = b, a
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return a, b
}

func newMem() *memConn {
	return &memConn{in: make(chan []byte, 1024), done: make(chan struct{}), wake: make(chan struct{}), events: make(chan path.Event, 16)}
}

func (m *memConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		m.mu.Lock()
		rd, wake := m.rd, m.wake
		m.mu.Unlock()
		var timer <-chan time.Time
		var t *time.Timer
		if !rd.IsZero() {
			d := time.Until(rd)
			if d <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			t = time.NewTimer(d)
			timer = t.C
		}
		select {
		case p := <-m.in:
			if t != nil {
				t.Stop()
			}
			return copy(b, p), path.VirtualRemote(), nil
		case <-m.done:
			if t != nil {
				t.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-timer:
			return 0, nil, os.ErrDeadlineExceeded
		case <-wake:
			if t != nil {
				t.Stop()
			}
		}
	}
}

func (m *memConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case <-m.done:
		return 0, net.ErrClosed
	default:
	}
	select {
	case m.peer.in <- append([]byte(nil), b...):
	default:
	}
	return len(b), nil
}

func (m *memConn) Close() error {
	m.once.Do(func() { close(m.done); close(m.events) })
	return nil
}

func (m *memConn) LocalAddr() net.Addr              { return path.VirtualLocal() }
func (m *memConn) SetDeadline(t time.Time) error    { return m.SetReadDeadline(t) }
func (m *memConn) SetWriteDeadline(time.Time) error { return nil }
func (m *memConn) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.rd = t
	close(m.wake)
	m.wake = make(chan struct{})
	m.mu.Unlock()
	return nil
}
func (m *memConn) Path() path.Info           { return path.Info{Kind: path.Direct} }
func (m *memConn) Events() <-chan path.Event { return m.events }
