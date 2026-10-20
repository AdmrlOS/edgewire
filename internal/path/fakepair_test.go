package path

import (
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

// fakeConn is an in-memory PathConn of kind Direct for limiter/meter tests.
type fakeConn struct {
	in, out chan []byte
	mu      sync.Mutex
	dl      time.Time
	closed  chan struct{}
	once    sync.Once
}

func natsPair(t testing.TB) (a, b *fakeConn) {
	x, y := make(chan []byte, 1024), make(chan []byte, 1024)
	a = &fakeConn{in: x, out: y, closed: make(chan struct{})}
	b = &fakeConn{in: y, out: x, closed: make(chan struct{})}
	t.Cleanup(func() { a.Close(); b.Close() })
	return
}

func (c *fakeConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	dl := c.dl
	c.mu.Unlock()
	var tm <-chan time.Time
	if !dl.IsZero() {
		tm = time.After(time.Until(dl))
	}
	select {
	case m := <-c.in:
		return copy(p, m), VirtualRemote(), nil
	case <-tm:
		return 0, nil, os.ErrDeadlineExceeded
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *fakeConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case c.out <- append([]byte(nil), p...):
	default:
	}
	return len(p), nil
}

func (c *fakeConn) Close() error                  { c.once.Do(func() { close(c.closed) }); return nil }
func (c *fakeConn) LocalAddr() net.Addr           { return VirtualLocal() }
func (c *fakeConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }
func (c *fakeConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.dl = t
	c.mu.Unlock()
	return nil
}
func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }
func (c *fakeConn) Path() Info                       { return Info{Kind: Direct} }
func (c *fakeConn) Events() <-chan Event             { return nil }
