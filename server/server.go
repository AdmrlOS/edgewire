// Package server accepts an EdgeWire session on a device.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/edgewire/forward"
	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
	"github.com/AdmrlOS/edgewire/meter"
	"github.com/AdmrlOS/edgewire/path"
	"github.com/AdmrlOS/edgewire/session"
	"github.com/AdmrlOS/edgewire/signal"
	"github.com/pion/transport/v5"
)

// DefaultAcceptTimeout exceeds the client's 15 s ICE timeout plus a NATS
// fallback handshake.
const DefaultAcceptTimeout = 45 * time.Second

// Options configures Accept.
type Options struct {
	// Trust verifies the grant (required).
	Trust *grant.TrustStore
	// Application optionally pins this handler to a signed application.
	Application string
	// Compatibility explicitly permits a single pre-v2 rescue application.
	Compatibility grant.CompatibilityPolicy
	// Key is the device identity; it must match grant.device_pub (required).
	Key *identity.Keypair
	// Answer receives the device's ICE credentials and candidates once
	// gathered; the caller replies to the backend's ew.open request with
	// them. It is called at most once, before Accept blocks for the client.
	// If Accept fails before Answer was called, reply with the error instead.
	Answer func(signal.ICEInfo) error

	Interfaces      func(name string) bool
	IncludeLoopback bool
	// Net replaces the host network stack for ICE (tests, embedders); nil
	// uses the real one.
	Net transport.Net
	// RemoteAddrFilter is passed to path.ICEConfig.RemoteAddrFilter.
	RemoteAddrFilter func(net.IP) bool
	// OnICE, if set, receives the ICE path right after it is created, for
	// diagnostics and tests.
	OnICE         func(*path.ICEPath)
	AcceptTimeout time.Duration
	Curves        []tls.CurveID
	Logger        *slog.Logger
	Now           func() time.Time

	// MaxStdio caps concurrent stdio target processes per session (default
	// forward.DefaultMaxStdio).
	MaxStdio int

	// PktIgnored, if set, counts pkt frames dropped because ICE was healthy.
	PktIgnored *atomic.Uint64

	// Usage receives billing records every UsageInterval (default 60 s) and a
	// final one when the session ends.
	Usage         func(meter.UsageRecord)
	UsageInterval time.Duration
}

// CodeFor maps a verification error to the wire error code.
func CodeFor(err error) session.ErrorCode {
	switch {
	case errors.Is(err, grant.ErrExpired):
		return session.GrantExpired
	case errors.Is(err, grant.ErrInvalid), errors.Is(err, grant.ErrUnknown):
		return session.GrantInvalid
	}
	var se *session.Error
	if errors.As(err, &se) {
		return se.Code
	}
	return session.Internal
}

// Accept verifies the grant, answers ICE, waits for the client, completes
// the Auth exchange and, if targets is non-nil, starts forwarding streams
// and flows to the allowlist. With targets nil the caller serves
// AcceptStream/AcceptFlow itself (embedding); only grant.targets are
// authorised then. It takes ownership of sig.
func Accept(ctx context.Context, sg grant.SignedGrant, sig signal.Signaler, targets forward.Targets, opt Options) (session.Session, error) {
	fail := func(err error) (session.Session, error) { _ = sig.Close(); return nil, err }
	if opt.Trust == nil || opt.Key == nil || opt.Answer == nil {
		return fail(errors.New("edgewire: server needs Trust, Key and Answer"))
	}
	g, err := opt.Trust.VerifyWithPolicy(sg, opt.Compatibility)
	if err != nil {
		return fail(err)
	}
	if err := g.CheckApplication(opt.Application, opt.Compatibility); err != nil {
		return fail(err)
	}
	if !opt.Key.Public().Equal(g.DevicePub) {
		return fail(&session.Error{Code: session.GrantInvalid, Reason: "grant device_pub is not this device"})
	}
	inGrant := map[string]bool{}
	for _, t := range g.Targets {
		inGrant[t] = true
		if targets != nil && !targets.Allow(t) {
			return fail(&session.Error{Code: session.TargetDenied, Reason: fmt.Sprintf("target %q not configured on device", t)})
		}
	}
	if targets != nil {
		if err := targets.Validate(); err != nil {
			return fail(err)
		}
	}
	allow := func(id string) bool { return inGrant[id] && (targets == nil || targets.Allow(id)) }

	var natsConn atomic.Pointer[path.NATSConn]
	pktIgnored := opt.PktIgnored
	if pktIgnored == nil {
		pktIgnored = new(atomic.Uint64)
	}
	var sw *path.SwitchConn
	var ice *path.ICEPath
	// toNATS switches to the packet relay on the client's first pkt frame,
	// or when this side's own ICE fails or dies.
	toNATS := func(reason string) *path.NATSConn {
		if !g.Paths.NATS {
			return nil // packet relay is not part of this grant
		}
		if n := natsConn.Load(); n != nil {
			return n
		}
		fresh := path.NewNATS(sig)
		if !natsConn.CompareAndSwap(nil, fresh) {
			_ = fresh.Close()
			return natsConn.Load()
		}
		sw.Swap(fresh)
		sw.Notify(path.Event{Type: path.EventDegraded, Info: fresh.Path(), Reason: reason + ": using NATS packet relay"})
		ice.StopICE()
		return fresh
	}
	cfg := path.ICEConfig{
		Servers: g.ICEServers, AllowRelay: g.Paths.Relay,
		InterfaceFilter: opt.Interfaces, IncludeLoopback: opt.IncludeLoopback, Net: opt.Net, Logger: opt.Logger,
		RemoteAddrFilter: opt.RemoteAddrFilter,
		OnPkt: func(f signal.Frame) {
			// A pkt frame is unauthenticated until QUIC decrypts it, and
			// the first one forces the whole session onto the relay path.
			// Anyone who can publish on the session's signalling subject
			// could otherwise downgrade a healthy direct session, so only
			// honour it once our own ICE is not connected (never connected,
			// Disconnected or Failed), or the switch already happened.
			if natsConn.Load() == nil && ice.Connected() {
				if n := pktIgnored.Add(1); n == 1 && opt.Logger != nil {
					opt.Logger.Warn("ignoring pkt frame while ICE is connected")
				}
				return
			}
			if n := toNATS("peer switched to NATS"); n != nil {
				n.Deliver(f.Pkt)
			}
		},
	}
	if g.Paths.NATS {
		cfg.OnFailed = func(reason string) { toNATS(reason) }
	}
	ice, err = path.NewICE(cfg)
	if err != nil {
		return fail(err)
	}
	if opt.OnICE != nil {
		opt.OnICE(ice)
	}
	sw = path.NewSwitch(ice)
	cleanup := func() { _ = ice.Close(); _ = sig.Close() }
	ice.WaitGathered(ctx, path.GatherWait)
	info, err := ice.Local()
	if err != nil {
		cleanup()
		return nil, err
	}
	if err := opt.Answer(info); err != nil {
		cleanup()
		return nil, err
	}
	if err := ice.Start(ctx, sig, nil); err != nil {
		cleanup()
		return nil, err
	}

	mc := path.NewMeter(path.NewRate(sw, g.Limits.Mbps))
	var em *meter.Emitter
	if opt.Usage != nil {
		em = meter.Start(meter.Config{SID: g.SID, Org: g.Org, Dev: g.Dev, Key: opt.Key, Interval: opt.UsageInterval, Source: mc.Snapshot, Emit: opt.Usage})
	}
	at := opt.AcceptTimeout
	if at == 0 {
		at = DefaultAcceptTimeout
	}
	onClose := []func(){cleanup}
	if em != nil {
		onClose = append([]func(){em.Stop}, onClose...)
	}
	s, err := session.Listen(ctx, session.Config{
		Key: opt.Key, Signed: sg, Grant: g, Path: mc, Meter: mc,
		Compatibility: opt.Compatibility,
		Allow:         allow,
		VerifyRenew: func(n grant.SignedGrant) (*grant.Grant, error) {
			ng, err := opt.Trust.VerifyWithPolicy(n, opt.Compatibility)
			if err != nil {
				return nil, err
			}
			return ng, grant.CheckRenewal(g, ng)
		},
		HandshakeTimeout: at, Curves: opt.Curves, Logger: opt.Logger, Now: opt.Now,
		OnClose: onClose,
	})
	if err != nil {
		// session.Listen closed mc; run the remaining cleanup by hand.
		if em != nil {
			em.Stop()
		}
		cleanup()
		return nil, err
	}
	if targets != nil {
		fctx, stop := context.WithCancel(context.Background())
		go func() { <-s.Done(); stop() }()
		go forward.ServeWith(fctx, s, targets, forward.ServeOptions{MaxStdio: opt.MaxStdio})
	}
	return s, nil
}
