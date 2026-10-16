package path

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/signal"
	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
)

// Timeouts from RFC section 7.1.
const (
	DisconnectedTimeout = 5 * time.Second
	FailedTimeout       = 15 * time.Second
	KeepaliveInterval   = 2 * time.Second
	GatherWait          = 2 * time.Second
)

// Recovery timing for AutoRestart. ICE reports Disconnected after
// DisconnectedTimeout of silence and Failed FailedTimeout later; waiting for
// Failed leaves a QUIC session (30 s idle by default, and its probe backoff
// makes the tail of that unusable) too little time to be re-established. The
// controlling side therefore restarts shortly after Disconnected and keeps
// retrying. RestartRetry stays above the peer's RemoteRestartInterval so a
// retry is never refused as too soon.
const (
	RestartGrace = time.Second
	RestartRetry = RemoteRestartInterval + time.Second
)

// ICEConfig configures one ICE path.
type ICEConfig struct {
	Servers     []grant.ICEServer
	AllowRelay  bool // grant.paths.relay: without it TURN servers are ignored
	Controlling bool
	// InterfaceFilter returns true to keep an interface; nil uses
	// DefaultInterfaceFilter.
	InterfaceFilter func(name string) bool
	// IncludeLoopback gathers loopback host candidates (tests, same-host demos).
	IncludeLoopback bool
	// Net replaces the host network stack (tests drive a virtual network
	// through it); nil uses the real one with interfaces re-read on every
	// gather.
	Net transport.Net
	// OnPkt receives NATS packet-relay frames seen while pumping signalling.
	OnPkt func(signal.Frame)
	// AutoRestart restarts ICE, with retries, whenever a connected path stops
	// working (set on the controlling side; ignored while OnFailed is set).
	AutoRestart bool
	// OnFailed, if set, takes over recovery when ICE reaches Failed after
	// having connected, or when the agent is closed from outside (a dead
	// agent never reports Failed). AutoRestart is then not attempted. It
	// runs on its own goroutine.
	OnFailed func(reason string)
	// AllowPrivatePeers accepts remote candidates in RFC 1918, ULA and
	// CGNAT ranges. Without it they are accepted only when this side itself
	// gathered a private host candidate (a LAN or overlay peer is expected),
	// so a public-only device never probes the internal network on the word
	// of a signalling frame. Loopback is accepted only with IncludeLoopback.
	// Link-local, multicast and unspecified addresses are always refused.
	AllowPrivatePeers bool
	// RemoteAddrFilter, if set, is applied to every remote candidate address
	// in addition to the built-in policy; return false to refuse it. nil
	// means the built-in policy only.
	RemoteAddrFilter func(net.IP) bool
	// DisconnectedTimeout and FailedTimeout override the package defaults
	// (tests only; zero keeps the RFC values).
	DisconnectedTimeout, FailedTimeout time.Duration
	Logger                             *slog.Logger
}

// DefaultInterfaceFilter excludes container, overlay and VPN interfaces.
func DefaultInterfaceFilter(name string) bool {
	for _, p := range []string{"docker", "veth", "br-", "cni", "flannel", "wg", "tailscale"} {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return true
}

// ICEPath is a PathConn over a pion ICE agent. It also owns the signalling
// pump (candidates, restarts) because both ends need the identical logic.
type ICEPath struct {
	cfg   ICEConfig
	agent *ice.Agent
	conn  *ice.Conn
	log   *slog.Logger

	mu        sync.Mutex // serialises generation changes
	gen       atomic.Uint32
	remoteSet bool // remote credentials known for the current generation
	sig       signal.Signaler
	cancel    context.CancelFunc

	connected   chan struct{}
	connOnce    sync.Once
	closed      chan struct{}
	closeOnce   sync.Once
	stopOnce    sync.Once   // ICE teardown must not block packet-path handover
	stopped     atomic.Bool // set before this package closes the agent itself
	events      chan Event
	info        atomic.Value // Info
	recoverOnce sync.Once
	rd          time.Time

	// Signalling abuse limits (guarded by mu): the peer's frames are
	// untrusted input to the restart and candidate machinery.
	state             atomic.Int32 // ice.ConnectionState
	lastRemoteRestart time.Time
	remoteCands       int // remote candidates accepted this generation
	now               func() time.Time
	turnAddrs         map[netip.Addr]struct{}
}

// Limits on what a peer can make us do through signalling.
const (
	// RemoteRestartInterval is the minimum gap between restarts the peer starts.
	RemoteRestartInterval = 5 * time.Second
	maxRemoteCands        = 32  // per generation
	maxCandLen            = 512 // bytes of a candidate line
	maxCredLen            = 256 // bytes of ufrag or pwd
)

// NewICE creates the agent and starts gathering. Candidates are trickled once
// Start is called.
func NewICE(cfg ICEConfig) (*ICEPath, error) {
	lg := cfg.Logger
	if lg == nil {
		lg = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	p := &ICEPath{cfg: cfg, log: lg, connected: make(chan struct{}), closed: make(chan struct{}), events: make(chan Event, 32), now: time.Now}
	p.info.Store(Info{Kind: Direct})

	var urls []*stun.URI
	types := []ice.CandidateType{ice.CandidateTypeHost, ice.CandidateTypeServerReflexive}
	for _, s := range cfg.Servers {
		for _, raw := range s.URLs {
			u, err := stun.ParseURI(raw)
			if err != nil {
				return nil, fmt.Errorf("path: ice url %q: %w", raw, err)
			}
			if u.Scheme == stun.SchemeTypeTURN || u.Scheme == stun.SchemeTypeTURNS {
				p.addTURNAddrs(u.Host)
				if !cfg.AllowRelay {
					continue
				}
				u.Username, u.Password = s.Username, s.Credential
			}
			urls = append(urls, u)
		}
	}
	if cfg.AllowRelay {
		types = append(types, ice.CandidateTypeRelay)
	}
	filter := cfg.InterfaceFilter
	if filter == nil {
		filter = DefaultInterfaceFilter
	}
	dt, ft := cfg.DisconnectedTimeout, cfg.FailedTimeout
	if dt == 0 {
		dt = DisconnectedTimeout
	}
	if ft == 0 {
		ft = FailedTimeout
	}
	opts := []ice.AgentOption{
		ice.WithUrls(urls),
		ice.WithNetworkTypes([]ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6}),
		ice.WithCandidateTypes(types),
		ice.WithDisconnectedTimeout(dt),
		ice.WithFailedTimeout(ft),
		ice.WithKeepaliveInterval(KeepaliveInterval),
		ice.WithInterfaceFilter(filter),
		ice.WithIPFilter(func(ip net.IP) bool { return !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() }),
	}
	if cfg.IncludeLoopback {
		opts = append(opts, ice.WithIncludeLoopback())
	}
	if cfg.Net != nil {
		opts = append(opts, ice.WithNet(cfg.Net))
	} else {
		fn, err := newFreshNet()
		if err != nil {
			return nil, err
		}
		opts = append(opts, ice.WithNet(fn))
	}
	a, err := ice.NewAgentWithOptions(opts...)
	if err != nil {
		return nil, err
	}
	p.agent = a
	if err := a.OnConnectionStateChange(p.onState); err != nil {
		_ = a.Close()
		return nil, err
	}
	if err := a.OnSelectedCandidatePairChange(p.onPair); err != nil {
		_ = a.Close()
		return nil, err
	}
	return p, nil
}

// addTURNAddrs resolves a TURN server host once, so onPair can recognise a
// peer that is reachable only through the relay (see onPair).
func (p *ICEPath) addTURNAddrs(host string) {
	if p.turnAddrs == nil {
		p.turnAddrs = map[netip.Addr]struct{}{}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		p.turnAddrs[ip.Unmap()] = struct{}{}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		p.log.Warn("cannot resolve turn server; relay detection for it is by candidate type only", "host", host, "err", err)
		return
	}
	for _, ip := range ips {
		p.turnAddrs[ip.Unmap()] = struct{}{}
	}
}

func (p *ICEPath) onState(s ice.ConnectionState) {
	p.log.Debug("ice state", "state", s.String())
	p.state.Store(int32(s))
	switch s {
	case ice.ConnectionStateConnected:
		p.connOnce.Do(func() { close(p.connected) })
		if p.cfg.AutoRestart && p.cfg.OnFailed == nil {
			p.recoverOnce.Do(func() { go p.recoverLoop() })
		}
	case ice.ConnectionStateDisconnected:
		// Not torn down: ICE often recovers, and QUIC survives a short gap.
		emit(p.events, Event{Type: EventDegraded, Info: p.Path(), Reason: "ice disconnected"})
	case ice.ConnectionStateFailed:
		emit(p.events, Event{Type: EventDegraded, Info: p.Path(), Reason: "ice failed"})
		if p.cfg.OnFailed != nil && p.wasConnected() {
			go p.cfg.OnFailed("ice failed")
			return
		}
	case ice.ConnectionStateClosed:
		if p.stopped.Load() || !p.wasConnected() {
			return
		}
		emit(p.events, Event{Type: EventDegraded, Info: p.Path(), Reason: "ice agent closed"})
		if p.cfg.OnFailed != nil {
			go p.cfg.OnFailed("ice agent closed")
		}
	}
}

// Connected reports whether the agent is currently in the Connected (or
// Completed) state: false before the first connection and again once it
// reports Disconnected, Failed or Closed.
func (p *ICEPath) Connected() bool {
	switch ice.ConnectionState(p.state.Load()) {
	case ice.ConnectionStateConnected, ice.ConnectionStateCompleted:
		return true
	}
	return false
}

func (p *ICEPath) wasConnected() bool {
	select {
	case <-p.connected:
		return true
	default:
		return false
	}
}

// recoverLoop restarts ICE while a path that once worked is down: RestartGrace
// after the first sign of trouble, then every RestartRetry until it connects
// again or the path is closed. Each attempt re-reads the host's interfaces, so
// a new address becomes a candidate.
func (p *ICEPath) recoverLoop() {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	var down, last time.Time
	for {
		select {
		case <-p.closed:
			return
		case <-tick.C:
		}
		now := p.now()
		if p.Connected() {
			down = time.Time{}
			continue
		}
		if down.IsZero() {
			down = now
		}
		if now.Sub(down) < RestartGrace || now.Sub(last) < RestartRetry {
			continue
		}
		if p.restartPending() && now.Sub(last) < 3*RestartRetry {
			continue // answered and still checking: let it finish
		}
		last = now
		if err := p.retryRestart(); err != nil {
			p.log.Warn("ice restart", "err", err)
		}
	}
}

// restartPending reports a restart the peer has answered whose connectivity
// checks are still running; restarting again would only reset them.
func (p *ICEPath) restartPending() bool {
	if ice.ConnectionState(p.state.Load()) != ice.ConnectionStateChecking {
		return false
	}
	return p.remoteSetting()
}

// retryRestart starts the next restart attempt. If the peer never answered
// the previous one, the peer may not have seen it, so the same generation is
// sent again (the peer accepts only the generation after its own, so skipping
// ahead would be ignored for good). shortcut: a restart the peer processed but
// whose answer was lost is not recovered by this; the peer then sits one
// generation ahead and refuses the repeat until its signalling is whole again.
func (p *ICEPath) retryRestart() error {
	p.mu.Lock()
	gen, answered := p.gen.Load(), p.remoteSet
	p.mu.Unlock()
	if answered {
		gen++
	}
	return p.restart(context.Background(), gen, true)
}

func (p *ICEPath) onPair(l, r ice.Candidate) {
	k := Direct
	if l.Type() == ice.CandidateTypeRelay || r.Type() == ice.CandidateTypeRelay || p.viaTURN(r) {
		k = RelayUDP
		if rc, ok := l.(*ice.CandidateRelay); ok {
			switch rc.RelayProtocol() {
			case "tcp", "tls", "dtls":
				k = RelayTLS
			}
		}
	}
	info := Info{Kind: k, LocalType: l.Type().String(), RemoteType: r.Type().String(),
		Local:  net.JoinHostPort(l.Address(), strconv.Itoa(l.Port())),
		Remote: net.JoinHostPort(r.Address(), strconv.Itoa(r.Port()))}
	p.info.Store(info)
	emit(p.events, Event{Type: EventPathChanged, Info: info})
	if k.Relayed() {
		emit(p.events, Event{Type: EventDegraded, Info: info, Reason: "relayed path: " + k.String()})
	}
}

// viaTURN reports a remote candidate that is really the peer's TURN
// allocation: the peer's relay candidate reaches us as a peer-reflexive (or
// server-reflexive) one from the TURN server's own address, because the peer
// need not signal it. Classifying it Direct would let a relayed path pass
// --direct checks and escape relay accounting.
func (p *ICEPath) viaTURN(r ice.Candidate) bool {
	if t := r.Type(); t != ice.CandidateTypePeerReflexive && t != ice.CandidateTypeServerReflexive {
		return false
	}
	ip, err := netip.ParseAddr(r.Address())
	if err != nil {
		return false
	}
	_, ok := p.turnAddrs[ip.Unmap()]
	return ok
}

// Local returns the local credentials and candidates gathered so far.
func (p *ICEPath) Local() (signal.ICEInfo, error) {
	u, pw, err := p.agent.GetLocalUserCredentials()
	if err != nil {
		return signal.ICEInfo{}, err
	}
	cs, err := p.agent.GetLocalCandidates()
	if err != nil {
		return signal.ICEInfo{}, err
	}
	info := signal.ICEInfo{Ufrag: u, Pwd: pw, Candidates: []string{}}
	for _, c := range cs {
		info.Candidates = append(info.Candidates, c.Marshal())
	}
	return info, nil
}

// Gather starts candidate gathering. Candidates are sent over the signaler
// as they appear (after Start) and are also readable through Local.
func (p *ICEPath) gather() error {
	return p.agent.GatherCandidates()
}

// WaitGathered returns when gathering completes or max elapses; the device
// uses it to build its ew.open reply.
func (p *ICEPath) WaitGathered(ctx context.Context, max time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, max)
	defer cancel()
	done := make(chan struct{})
	var once sync.Once
	_ = p.agent.OnCandidate(func(c ice.Candidate) {
		if c == nil {
			once.Do(func() { close(done) })
		}
		p.onLocalCandidate(c)
	})
	if err := p.gather(); err != nil {
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (p *ICEPath) onLocalCandidate(c ice.Candidate) {
	p.mu.Lock()
	sig, gen := p.sig, p.gen.Load()
	p.mu.Unlock()
	if sig == nil {
		return // not started yet; Start replays Local candidates
	}
	f := signal.Frame{T: signal.TEOF, G: gen}
	if c != nil {
		f = signal.Frame{T: signal.TCand, G: gen, Cand: c.Marshal()}
	}
	_ = sig.Send(context.Background(), f)
}

// Start begins signalling: it announces local credentials and candidates,
// then pumps incoming frames until Close. remote is the peer's initial
// advertisement if already known (the client has the device's from the open
// reply); the device passes nil and learns the client's from the first
// restart frame.
func (p *ICEPath) Start(_ context.Context, sig signal.Signaler, remote *signal.ICEInfo) error {
	// The pump outlives the setup ctx; Close stops it.
	ctx, cancel := context.WithCancel(context.Background())
	p.mu.Lock()
	p.sig, p.cancel = sig, cancel
	p.mu.Unlock()
	// Make sure candidate callbacks are installed and gathering has started
	// (idempotent if WaitGathered already did it).
	if gs, _ := p.agent.GetGatheringState(); gs == ice.GatheringStateNew {
		_ = p.agent.OnCandidate(p.onLocalCandidate)
		if err := p.gather(); err != nil {
			cancel()
			return err
		}
	}
	local, err := p.Local()
	if err != nil {
		cancel()
		return err
	}
	if err := p.announce(ctx, local); err != nil {
		cancel()
		return err
	}
	if remote != nil {
		if len(remote.Ufrag) > maxCredLen || len(remote.Pwd) > maxCredLen {
			cancel()
			return errors.New("path: remote ice credentials too long")
		}
		if err := p.setRemote(remote.Ufrag, remote.Pwd); err != nil {
			cancel()
			return err
		}
		for _, c := range remote.Candidates {
			p.addCandidate(c)
		}
	}
	go p.pump(ctx)
	return nil
}

func (p *ICEPath) announce(ctx context.Context, local signal.ICEInfo) error {
	gen := p.gen.Load()
	if err := p.sig.Send(ctx, signal.Frame{T: signal.TRestart, G: gen, Ufrag: local.Ufrag, Pwd: local.Pwd}); err != nil {
		return err
	}
	for _, c := range local.Candidates {
		if err := p.sig.Send(ctx, signal.Frame{T: signal.TCand, G: gen, Cand: c}); err != nil {
			return err
		}
	}
	return nil
}

func (p *ICEPath) setRemote(ufrag, pwd string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.remoteSet {
		return nil
	}
	var err error
	if p.conn != nil {
		// Restart keeps the agent's check loop running; StartDial/StartAccept
		// would fail with ErrMultipleStart, so only the credentials change.
		err = p.agent.SetRemoteCredentials(ufrag, pwd)
	} else if p.cfg.Controlling {
		p.conn, err = p.agent.StartDial(ufrag, pwd)
	} else {
		p.conn, err = p.agent.StartAccept(ufrag, pwd)
	}
	if err == nil {
		p.remoteSet = true
	}
	return err
}

func (p *ICEPath) addCandidate(s string) {
	c, ok := p.acceptCandidate(s)
	if !ok {
		return
	}
	if err := p.agent.AddRemoteCandidate(c); err != nil {
		p.log.Debug("add remote candidate", "err", err)
	}
}

// acceptCandidate parses a remote candidate and applies the policy: bounded
// length and count per generation, a literal IP address (no name for pion to
// resolve on the peer's behalf), and an address class we are willing to send
// STUN checks to.
func (p *ICEPath) acceptCandidate(s string) (ice.Candidate, bool) {
	if len(s) > maxCandLen {
		p.log.Debug("remote candidate too long")
		return nil, false
	}
	c, err := ice.UnmarshalCandidate(s)
	if err != nil {
		p.log.Debug("bad remote candidate", "err", err)
		return nil, false
	}
	ip, err := netip.ParseAddr(c.Address())
	if err != nil || c.Port() <= 0 || c.Port() > 65535 {
		p.log.Debug("remote candidate is not a literal ip:port")
		return nil, false
	}
	if !p.remoteIPAllowed(ip.Unmap()) {
		p.log.Debug("remote candidate address refused", "addr", ip)
		return nil, false
	}
	if f := p.cfg.RemoteAddrFilter; f != nil && !f(net.IP(ip.Unmap().AsSlice())) {
		p.log.Debug("remote candidate refused by RemoteAddrFilter", "addr", ip)
		return nil, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.remoteCands >= maxRemoteCands {
		p.log.Debug("too many remote candidates this generation")
		return nil, false
	}
	p.remoteCands++
	return c, true
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// remoteIPAllowed implements the address policy of ICEConfig.AllowPrivatePeers.
func (p *ICEPath) remoteIPAllowed(ip netip.Addr) bool {
	switch {
	case ip.IsUnspecified(), ip.IsMulticast(), ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return false // includes 169.254.0.0/16 (cloud metadata)
	case ip.IsLoopback():
		return p.cfg.IncludeLoopback
	case ip.IsPrivate() || cgnat.Contains(ip):
		return p.cfg.AllowPrivatePeers || p.hasPrivateHost()
	}
	return true
}

// hasPrivateHost reports whether we gathered a private host candidate, i.e.
// this side is itself on a private network and private peers are expected.
func (p *ICEPath) hasPrivateHost() bool {
	cs, err := p.agent.GetLocalCandidates()
	return err == nil && privateHostIn(cs)
}

func privateHostIn(cs []ice.Candidate) bool {
	for _, c := range cs {
		if c.Type() != ice.CandidateTypeHost {
			continue
		}
		if ip, err := netip.ParseAddr(c.Address()); err == nil {
			ip = ip.Unmap()
			if !ip.IsLoopback() && (ip.IsPrivate() || cgnat.Contains(ip)) {
				return true
			}
		}
	}
	return false
}

// frameOK bounds the size of signalling fields before any are used.
func frameOK(f signal.Frame) bool {
	return len(f.Cand) <= maxCandLen && len(f.Ufrag) <= maxCredLen && len(f.Pwd) <= maxCredLen
}

func (p *ICEPath) pump(ctx context.Context) {
	for {
		f, err := p.sig.Recv(ctx)
		if err != nil {
			return
		}
		if !frameOK(f) {
			p.log.Debug("oversize signalling frame dropped", "t", f.T)
			continue
		}
		switch f.T {
		case signal.TPkt:
			if p.cfg.OnPkt != nil {
				p.cfg.OnPkt(f)
			}
		case signal.TCand:
			if f.G == p.gen.Load() {
				p.addCandidate(f.Cand)
			}
		case signal.TRestart:
			p.onRemoteCreds(ctx, f)
		}
	}
}

// remoteRestartOK is the admission check for a peer-initiated restart: only
// the next generation, and not more often than RemoteRestartInterval. An
// unchecked restart tears down gathering and allocations, so a flood of
// frames with large generations would otherwise be a cheap denial of service.
func (p *ICEPath) remoteRestartOK(g uint32) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if uint64(g) > uint64(p.gen.Load())+1 {
		return false
	}
	now := p.now()
	if !p.lastRemoteRestart.IsZero() && now.Sub(p.lastRemoteRestart) < RemoteRestartInterval {
		return false
	}
	p.lastRemoteRestart = now
	return true
}

func (p *ICEPath) onRemoteCreds(ctx context.Context, f signal.Frame) {
	cur := p.gen.Load()
	if f.G < cur || f.Ufrag == "" || f.Pwd == "" {
		return
	}
	if uint64(f.G) > uint64(cur)+1 {
		p.log.Warn("ice restart generation skipped, ignored", "cur", cur, "got", f.G)
		return
	}
	if f.G > cur {
		if !p.remoteRestartOK(f.G) {
			p.log.Warn("remote ice restart rate limited", "gen", f.G)
			return
		}
		// Peer-initiated restart: restart ourselves under the same
		// generation and answer with fresh credentials.
		if err := p.restartTo(ctx, f.G); err != nil {
			p.log.Warn("ice restart (remote)", "err", err)
			return
		}
	}
	first := !p.remoteSetting()
	if err := p.setRemote(f.Ufrag, f.Pwd); err != nil {
		p.log.Warn("ice set remote", "err", err)
		return
	}
	if first && !p.cfg.Controlling && f.G == 0 {
		// The device's late candidates may have been sent before the client
		// subscribed; replay them now that the client is demonstrably there.
		if l, err := p.Local(); err == nil {
			for _, c := range l.Candidates {
				_ = p.sig.Send(ctx, signal.Frame{T: signal.TCand, G: 0, Cand: c})
			}
		}
	}
}

func (p *ICEPath) remoteSetting() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.remoteSet
}

// Restart begins an ICE restart initiated locally.
func (p *ICEPath) Restart() error { return p.restartTo(context.Background(), p.gen.Load()+1) }

func (p *ICEPath) restartTo(ctx context.Context, gen uint32) error {
	return p.restart(ctx, gen, false)
}

// restart moves to generation gen: a peer-initiated restart for gen we are
// already on is a glare and ignored, a local retry (again) sends it afresh.
func (p *ICEPath) restart(ctx context.Context, gen uint32, again bool) error {
	p.mu.Lock()
	if cur := p.gen.Load(); gen != 0 && (gen < cur || gen == cur && !again) {
		p.mu.Unlock()
		return nil // already there (glare)
	}
	p.gen.Store(gen)
	p.remoteSet = false
	p.remoteCands = 0
	err := p.agent.Restart("", "")
	p.mu.Unlock()
	if err != nil {
		return err
	}
	if err := p.gather(); err != nil {
		return err
	}
	local, err := p.Local()
	if err != nil {
		return err
	}
	return p.sendCreds(ctx, local, gen)
}

func (p *ICEPath) sendCreds(ctx context.Context, l signal.ICEInfo, gen uint32) error {
	return p.sig.Send(ctx, signal.Frame{T: signal.TRestart, G: gen, Ufrag: l.Ufrag, Pwd: l.Pwd})
}

// Wait blocks until ICE is connected, ctx is done or timeout elapses.
func (p *ICEPath) Wait(ctx context.Context, timeout time.Duration) error {
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-p.connected:
		return nil
	case <-t.C:
		return errors.New("path: ice connect timeout")
	case <-ctx.Done():
		return ctx.Err()
	case <-p.closed:
		return net.ErrClosed
	}
}

func (p *ICEPath) ReadFrom(b []byte) (int, net.Addr, error) {
	// QUIC may start reading before the peer's credentials arrive (device
	// side), so wait for the conn instead of failing.
	var c *ice.Conn
	for {
		p.mu.Lock()
		c = p.conn
		rd := p.rd
		p.mu.Unlock()
		if c != nil {
			break
		}
		if !rd.IsZero() && time.Now().After(rd) {
			return 0, nil, os.ErrDeadlineExceeded
		}
		select {
		case <-p.closed:
			return 0, nil, net.ErrClosed
		case <-time.After(20 * time.Millisecond):
		}
	}
	n, err := c.Read(b)
	if err != nil {
		select {
		case <-p.closed:
			return 0, nil, net.ErrClosed
		default:
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, nil, err
		}
		// The agent died underneath us (closed from outside, or torn
		// down after Failed). QUIC would treat a read error as fatal, so
		// park instead: the owner either swaps the path (which expires
		// our read deadline and retries on the new conn) or closes us.
		return 0, nil, p.parkUntilReplaced()
	}
	return n, virtualRemote, nil
}

// parkUntilReplaced blocks a reader whose agent is gone until Close or the
// read deadline, whichever comes first.
func (p *ICEPath) parkUntilReplaced() error {
	for {
		p.mu.Lock()
		rd := p.rd
		p.mu.Unlock()
		if !rd.IsZero() && time.Now().After(rd) {
			return os.ErrDeadlineExceeded
		}
		select {
		case <-p.closed:
			return net.ErrClosed
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (p *ICEPath) WriteTo(b []byte, _ net.Addr) (int, error) {
	p.mu.Lock()
	c := p.conn
	p.mu.Unlock()
	if c == nil {
		return len(b), nil
	}
	n, err := c.Write(b)
	if err != nil {
		select {
		case <-p.closed:
			return n, err
		default:
		}
		// Mid-restart, or the agent died and the owner is about to swap
		// the path: drop like a lossy link instead of failing QUIC.
		return len(b), nil
	}
	return n, err
}

func (p *ICEPath) Close() error {
	p.closeOnce.Do(func() {
		p.stopped.Store(true)
		close(p.closed)
		p.mu.Lock()
		if p.cancel != nil {
			p.cancel()
		}
		p.mu.Unlock()
		_ = p.agent.Close()
		close(p.events)
	})
	return nil
}

func (p *ICEPath) LocalAddr() net.Addr  { return virtualLocal }
func (p *ICEPath) Path() Info           { return p.info.Load().(Info) }
func (p *ICEPath) Events() <-chan Event { return p.events }

func (p *ICEPath) SetDeadline(t time.Time) error { return p.SetReadDeadline(t) }
func (p *ICEPath) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	p.rd = t
	c := p.conn
	p.mu.Unlock()
	if c == nil {
		return nil
	}
	return c.SetReadDeadline(t)
}
func (p *ICEPath) SetWriteDeadline(time.Time) error { return nil }

// Agent exposes the pion agent for tests and diagnostics.
func (p *ICEPath) Agent() *ice.Agent { return p.agent }

// StopICE retires ICE without waiting for gathering teardown and keeps the
// signalling pump running for packet frames. Pion's Close
// waits for pending TURN TCP connects, which can outlive the device's accept
// deadline. The packet relay and signalling pump must be usable immediately;
// Close still joins agent teardown when the whole session ends.
func (p *ICEPath) StopICE() {
	p.stopped.Store(true)
	p.stopOnce.Do(func() { go func() { _ = p.agent.Close() }() })
}
