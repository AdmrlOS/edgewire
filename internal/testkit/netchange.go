package testkit

import (
	"net"
	"sync/atomic"
	"testing"

	"github.com/pion/logging"
	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/vnet"
)

// MoveNet is a host whose network stack can be swapped underneath running
// agents: sockets made before move keep the old stack (and its address),
// everything made afterwards, including the interface list, uses the new one.
type MoveNet struct{ cur atomic.Pointer[vnet.Net] }

func (m *MoveNet) n() *vnet.Net { return m.cur.Load() }

func (m *MoveNet) ListenPacket(a, b string) (net.PacketConn, error) { return m.n().ListenPacket(a, b) }
func (m *MoveNet) ListenUDP(a string, l *net.UDPAddr) (transport.UDPConn, error) {
	return m.n().ListenUDP(a, l)
}
func (m *MoveNet) ListenTCP(a string, l *net.TCPAddr) (transport.TCPListener, error) {
	return m.n().ListenTCP(a, l)
}
func (m *MoveNet) Dial(a, b string) (net.Conn, error) { return m.n().Dial(a, b) }
func (m *MoveNet) DialUDP(a string, l, r *net.UDPAddr) (transport.UDPConn, error) {
	return m.n().DialUDP(a, l, r)
}
func (m *MoveNet) DialTCP(a string, l, r *net.TCPAddr) (transport.TCPConn, error) {
	return m.n().DialTCP(a, l, r)
}
func (m *MoveNet) ResolveIPAddr(a, b string) (*net.IPAddr, error) { return m.n().ResolveIPAddr(a, b) }
func (m *MoveNet) ResolveUDPAddr(a, b string) (*net.UDPAddr, error) {
	return m.n().ResolveUDPAddr(a, b)
}
func (m *MoveNet) ResolveTCPAddr(a, b string) (*net.TCPAddr, error) {
	return m.n().ResolveTCPAddr(a, b)
}
func (m *MoveNet) Interfaces() ([]*transport.Interface, error) { return m.n().Interfaces() }
func (m *MoveNet) InterfaceByIndex(i int) (*transport.Interface, error) {
	return m.n().InterfaceByIndex(i)
}
func (m *MoveNet) InterfaceByName(s string) (*transport.Interface, error) {
	return m.n().InterfaceByName(s)
}
func (m *MoveNet) CreateDialer(d *net.Dialer) transport.Dialer { return m.n().CreateDialer(d) }
func (m *MoveNet) CreateListenConfig(c *net.ListenConfig) transport.ListenConfig {
	return m.n().CreateListenConfig(c)
}

// NetChange is a LAN with a device (10.0.0.9) and a client that starts at
// 10.0.0.2 and can move to 10.0.0.3. Once moved, the old address is dead: the
// router drops everything to or from it, like a Wi-Fi network that is gone.
type NetChange struct {
	Cli, Dev *MoveNet
	OldIP    string
	newNet   *vnet.Net
	dead     atomic.Bool
}

func NewNetChange(t *testing.T) *NetChange {
	t.Helper()
	r, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: "10.0.0.0/24", LoggerFactory: logging.NewDefaultLoggerFactory()})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(ip string) *vnet.Net {
		n, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{ip}})
		if err != nil {
			t.Fatal(err)
		}
		if err := r.AddNet(n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	e := &NetChange{Cli: &MoveNet{}, Dev: &MoveNet{}, OldIP: "10.0.0.2"}
	e.Cli.cur.Store(mk(e.OldIP))
	e.Dev.cur.Store(mk("10.0.0.9"))
	e.newNet = mk("10.0.0.3")
	r.AddChunkFilter(func(c vnet.Chunk) bool {
		if !e.dead.Load() {
			return true
		}
		for _, a := range []net.Addr{c.SourceAddr(), c.DestinationAddr()} {
			if u, ok := a.(*net.UDPAddr); ok && u.IP.String() == e.OldIP {
				return false
			}
		}
		return true
	})
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Stop() })
	return e
}

// Move switches the client to the new address and kills the old one.
func (e *NetChange) Move() {
	e.dead.Store(true)
	e.Cli.cur.Store(e.newNet)
}
