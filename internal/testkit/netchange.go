package testkit

import (
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/pion/turn/v5"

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
// MoveDev does the same to the device (10.0.0.9 -> 10.0.0.10). Blackhole and
// CutDirect model outages that leave every address in place.
type NetChange struct {
	Cli, Dev *MoveNet
	OldIP    string

	cliNew, devNew *vnet.Net
	turnNet        *vnet.Net
	r              *vnet.Router

	mu         sync.Mutex
	dead       map[string]bool
	cliIP      string
	devIP      string
	blackhole  bool    // drop everything to or from the client's current address
	cutDirect  bool    // drop client <-> device traffic, TURN stays reachable
	lossPct    float64 // random loss of every chunk, percent
	lossModel  *LossModel
	mtu        int // IP packet ceiling, zero disables virtual MTU filtering
	turnServer *turn.Server
	hook       func(src, dst *net.UDPAddr, b []byte) bool // SetHook

	// QUIC-looking packets (first byte has the QUIC fixed bit, STUN does not)
	// delivered after Mark, per direction: when the path can carry QUIC again.
	pkts, bytes int64 // delivered chunks and payload bytes
	marked      bool
	c2d, d2c    time.Time
}

var buildMu sync.Mutex

const turnIP = "10.0.0.100"

func NewNetChange(t *testing.T) *NetChange { return NewNetChangeDelay(t, 0) }

// NewNetChangeDelay is NewNetChange with a one-way latency on every packet.
func NewNetChangeDelay(t *testing.T, oneWay time.Duration) *NetChange {
	return newNetChangeImpaired(t, oneWay, 0)
}

// NewNetChangeProfile applies delay/jitter immediately; call SetLossModel after
// handshaking when measuring steady-state rather than establishment failure.
func NewNetChangeProfile(t *testing.T, p LossProfile) *NetChange {
	return newNetChangeImpaired(t, p.RTT/2, p.Jitter)
}

// SetMTU sets an IPv4 ceiling including the 20-byte IP and 8-byte UDP headers.
func (e *NetChange) SetMTU(mtu int)            { e.mu.Lock(); e.mtu = mtu; e.mu.Unlock() }
func (e *NetChange) SetLossModel(m *LossModel) { e.mu.Lock(); e.lossModel = m; e.mu.Unlock() }
func newNetChangeImpaired(t *testing.T, oneWay, jitter time.Duration) *NetChange {
	t.Helper()
	// pion/transport's vnet hands out MAC addresses from an unsynchronised
	// global counter: build one LAN at a time.
	buildMu.Lock()
	defer buildMu.Unlock()
	r, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: "10.0.0.0/24", LoggerFactory: logging.NewDefaultLoggerFactory(), MinDelay: oneWay, MaxJitter: jitter, QueueSize: 65536})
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
	e := &NetChange{Cli: &MoveNet{}, Dev: &MoveNet{}, OldIP: "10.0.0.2", r: r,
		dead: map[string]bool{}, cliIP: "10.0.0.2", devIP: "10.0.0.9"}
	e.Cli.cur.Store(mk(e.OldIP))
	e.Dev.cur.Store(mk("10.0.0.9"))
	e.cliNew = mk("10.0.0.3")
	e.devNew = mk("10.0.0.10")
	e.turnNet = mk(turnIP)
	r.AddChunkFilter(func(c vnet.Chunk) bool {
		var src, dst string
		su, _ := c.SourceAddr().(*net.UDPAddr)
		du, _ := c.DestinationAddr().(*net.UDPAddr)
		if su != nil {
			src = su.IP.String()
		}
		if du != nil {
			dst = du.IP.String()
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.mtu > 0 && len(c.UserData())+28 > e.mtu {
			return false
		}
		if !e.allow(src, dst) {
			return false
		}
		if e.hook != nil && su != nil && du != nil && !e.hook(su, du, c.UserData()) {
			return false
		}
		e.record(c.UserData(), src, dst)
		e.pkts++
		e.bytes += int64(len(c.UserData()))
		return true
	})
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		e.mu.Lock()
		ts := e.turnServer
		e.mu.Unlock()
		if ts != nil {
			_ = ts.Close()
		}
		_ = r.Stop()
	})
	return e
}

// allow decides whether the router delivers a chunk; e.mu is held.
func (e *NetChange) allow(src, dst string) bool {
	if e.lossModel != nil && e.lossModel.Drop() {
		return false
	}
	if e.lossPct > 0 && rand.Float64()*100 < e.lossPct {
		return false
	}
	if e.dead[src] || e.dead[dst] {
		return false
	}
	if e.blackhole && (src == e.cliIP || dst == e.cliIP) {
		return false
	}
	if e.cutDirect {
		pair := func(a, b string) bool { return (a == e.cliIP || a == "10.0.0.3") && (b == e.devIP || b == "10.0.0.10") }
		if pair(src, dst) || pair(dst, src) {
			return false
		}
	}
	return true
}

// record notes the first delivered QUIC-looking packet per direction.
func (e *NetChange) record(b []byte, src, dst string) {
	if !e.marked || len(b) == 0 || b[0]&0xc0 == 0 {
		return
	}
	isCli := func(ip string) bool { return ip == "10.0.0.2" || ip == "10.0.0.3" }
	isDev := func(ip string) bool { return ip == "10.0.0.9" || ip == "10.0.0.10" }
	switch {
	case isCli(src) || (src == turnIP && isDev(dst)):
		if e.c2d.IsZero() {
			e.c2d = time.Now()
		}
	case isDev(src) || (src == turnIP && isCli(dst)):
		if e.d2c.IsZero() {
			e.d2c = time.Now()
		}
	}
}

// Stats returns the packets and payload bytes the LAN has delivered so far.
func (e *NetChange) Stats() (pkts, bytes int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pkts, e.bytes
}

// Mark starts watching for the first QUIC packet delivered in each direction
// from now on; QUICReady returns the later of the two (zero until both seen).
func (e *NetChange) Mark() {
	e.mu.Lock()
	e.marked, e.c2d, e.d2c = true, time.Time{}, time.Time{}
	e.mu.Unlock()
}

func (e *NetChange) QUICReady() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.c2d.IsZero() || e.d2c.IsZero() {
		return time.Time{}
	}
	if e.c2d.After(e.d2c) {
		return e.c2d
	}
	return e.d2c
}

// AddTURN starts a TURN server on the LAN (10.0.0.100) and returns the ICE
// server entry for a grant with paths.relay set.
func (e *NetChange) AddTURN(t *testing.T) grant.ICEServer {
	t.Helper()
	pc, err := e.turnNet.ListenPacket("udp4", turnIP+":3478")
	if err != nil {
		t.Fatal(err)
	}
	ts, err := turn.NewServer(turn.ServerConfig{
		Realm: "test",
		AuthHandler: func(ra *turn.RequestAttributes) (string, []byte, bool) {
			return ra.Username, turn.GenerateAuthKey(ra.Username, ra.Realm, "password"), true
		},
		PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: pc,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{RelayAddress: net.ParseIP(turnIP), Address: turnIP, Net: e.turnNet}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.turnServer = ts
	e.mu.Unlock()
	return grant.ICEServer{URLs: []string{"turn:" + turnIP + ":3478?transport=udp"}, Username: "user", Credential: "password"}
}

// Move switches the client to the new address and kills the old one.
func (e *NetChange) Move() {
	e.mu.Lock()
	e.dead[e.cliIP] = true
	e.cliIP = "10.0.0.3"
	e.mu.Unlock()
	e.Cli.cur.Store(e.cliNew)
}

// MoveDev switches the device to a new address (10.0.0.10) and kills the old one.
func (e *NetChange) MoveDev() {
	e.mu.Lock()
	e.dead[e.devIP] = true
	e.devIP = "10.0.0.10"
	e.mu.Unlock()
	e.Dev.cur.Store(e.devNew)
}

// Blackhole drops all of the client's traffic for d, then restores it; no
// address changes.
func (e *NetChange) Blackhole(d time.Duration) {
	e.mu.Lock()
	e.blackhole = true
	e.mu.Unlock()
	time.AfterFunc(d, func() {
		e.mu.Lock()
		e.blackhole = false
		e.mu.Unlock()
	})
}

// CutDirect drops client <-> device packets for good while TURN stays
// reachable (a middlebox that kills the direct path only).
func (e *NetChange) CutDirect() {
	e.mu.Lock()
	e.cutDirect = true
	e.mu.Unlock()
}

// SetLoss drops every chunk on the LAN with probability pct percent (a lossy
// but alive path); 0 switches it off.
func (e *NetChange) SetLoss(pct float64) {
	e.mu.Lock()
	e.lossPct = pct
	e.mu.Unlock()
}

// SetHook installs f on every UDP chunk the LAN would otherwise deliver
// (after the outage and loss models); f returns false to drop the chunk. It
// runs under the LAN's lock and must not block. nil removes it.
func (e *NetChange) SetHook(f func(src, dst *net.UDPAddr, b []byte) bool) {
	e.mu.Lock()
	e.hook = f
	e.mu.Unlock()
}

// TURNIP is the LAN address of the server AddTURN starts.
const TURNIP = turnIP

// RestoreDirect undoes CutDirect.
func (e *NetChange) RestoreDirect() {
	e.mu.Lock()
	e.cutDirect = false
	e.mu.Unlock()
}
