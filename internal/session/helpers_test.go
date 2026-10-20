package session

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
)

// udpPath is a PathConn over a connected pair of real loopback UDP sockets.
type udpPath struct {
	c      *net.UDPConn
	remote *net.UDPAddr
	events chan path.Event
}

func (u *udpPath) ReadFrom(b []byte) (int, net.Addr, error) {
	n, _, err := u.c.ReadFromUDP(b)
	return n, path.VirtualRemote(), err
}
func (u *udpPath) WriteTo(b []byte, _ net.Addr) (int, error) { return u.c.WriteToUDP(b, u.remote) }
func (u *udpPath) Close() error                              { return u.c.Close() }
func (u *udpPath) LocalAddr() net.Addr                       { return u.c.LocalAddr() }
func (u *udpPath) SetDeadline(t time.Time) error             { return u.c.SetDeadline(t) }
func (u *udpPath) SetReadDeadline(t time.Time) error         { return u.c.SetReadDeadline(t) }
func (u *udpPath) SetWriteDeadline(t time.Time) error        { return u.c.SetWriteDeadline(t) }
func (u *udpPath) Path() path.Info                           { return path.Info{Kind: path.Direct} }
func (u *udpPath) Events() <-chan path.Event                 { return u.events }

// udpPair returns two PathConns bound to loopback UDP ports and pointed at
// each other.
func udpPair(t testing.TB) (cli, dev *udpPath) {
	t.Helper()
	a, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	cli = &udpPath{c: a, remote: b.LocalAddr().(*net.UDPAddr), events: make(chan path.Event)}
	dev = &udpPath{c: b, remote: a.LocalAddr().(*net.UDPAddr), events: make(chan path.Event)}
	return cli, dev
}

// lossyPath drops selected outbound packets. Only packets of at least
// minLen bytes are counted, which excludes handshake-free control traffic
// and ACKs when datagrams are large; of every period counted packets the
// ones at positions in drop are discarded.
type lossyPath struct {
	path.PathConn
	on     atomic.Bool
	minLen int
	maxLen int
	period int
	drop   map[int]bool

	n       atomic.Int64
	dropped atomic.Int64
}

func (l *lossyPath) WriteTo(b []byte, a net.Addr) (int, error) {
	if l.on.Load() && len(b) >= l.minLen && (l.maxLen == 0 || len(b) <= l.maxLen) {
		i := int(l.n.Add(1)-1) % l.period
		if l.drop[i] {
			l.dropped.Add(1)
			return len(b), nil
		}
	}
	return l.PathConn.WriteTo(b, a)
}
