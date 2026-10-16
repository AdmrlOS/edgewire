// Package client dials an EdgeWire session to a device.
package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
	"github.com/AdmrlOS/edgewire/path"
	"github.com/AdmrlOS/edgewire/session"
	"github.com/AdmrlOS/edgewire/signal"
	"github.com/pion/transport/v5"
)

// DeviceICE is the device's ICE answer from the ew.open reply.
type DeviceICE = signal.ICEInfo

// ICETimeout is how long ICE gets before the NATS fallback (RFC section 6).
const ICETimeout = 15 * time.Second

// Options configures Dial.
type Options struct {
	// Key is the client's ephemeral identity; it must match grant.client_pub.
	Key *identity.Keypair
	// Trust verifies the grant (signatures, scope, validity) before dialling
	// (required). Without it a client would run on whatever the signalling
	// path or a hostile API hands it, so Dial refuses a nil store.
	Trust *grant.TrustStore
	// Device, if set, is the device the caller asked for; the grant must be
	// for exactly that device (grant.dev).
	Device string
	// Scope, if set (grant.ScopeStandard or grant.ScopeRescue), must equal
	// the grant's scope.
	Scope string
	// Application optionally pins the signed application to this client.
	Application string
	// Compatibility explicitly permits a single pre-v2 rescue application.
	Compatibility grant.CompatibilityPolicy
	// Interfaces filters ICE interfaces; nil uses path.DefaultInterfaceFilter.
	Interfaces func(name string) bool
	// IncludeLoopback gathers loopback candidates (tests and same-host demos).
	IncludeLoopback bool
	// Net replaces the host network stack for ICE (tests, embedders); nil
	// uses the real one.
	Net transport.Net
	// ICETimeout overrides the 15 s fallback timer.
	ICETimeout time.Duration
	// ForceNATS skips ICE and uses the NATS packet path directly. It is only
	// valid when grant.paths.nats is set; otherwise Dial returns *ErrNoPath.
	ForceNATS bool
	// OnICE, if set, receives the ICE path right after it is created, for
	// diagnostics and tests (inspect candidates, force a restart, kill the
	// agent).
	OnICE  func(*path.ICEPath)
	Curves []tls.CurveID
	Logger *slog.Logger
	Now    func() time.Time
}

// ErrNoPath is returned when no path could be established.
type ErrNoPath struct{ RelayNotEntitled bool }

func (e *ErrNoPath) Error() string {
	if e.RelayNotEntitled {
		return "edgewire: NO_PATH (relay_not_entitled: direct path failed and relay is not part of this grant)"
	}
	return "edgewire: NO_PATH"
}

// Dial establishes a session. It takes ownership of sig and closes it when
// the session ends (or when Dial fails).
func Dial(ctx context.Context, sg grant.SignedGrant, dev DeviceICE, sig signal.Signaler, opt Options) (session.Session, error) {
	fail := func(err error) (session.Session, error) { _ = sig.Close(); return nil, err }
	g, err := checkGrant(sg, opt)
	if err != nil {
		return fail(err)
	}
	if opt.Key == nil || !opt.Key.Public().Equal(g.ClientPub) {
		return fail(errors.New("edgewire: client key does not match grant client_pub"))
	}

	if opt.ForceNATS && !g.Paths.NATS {
		return fail(&ErrNoPath{RelayNotEntitled: !g.Paths.Relay})
	}

	// fallback moves a live session from ICE to the NATS packet path: the
	// QUIC connection stays up (its remote address is virtual) and only the
	// PathConn underneath is swapped. It runs when ICE fails mid-session or
	// when the device has already switched and its first pkt frame arrives.
	var natsConn atomic.Pointer[path.NATSConn]
	var swp atomic.Pointer[path.SwitchConn]
	var icep atomic.Pointer[path.ICEPath]
	fallback := func(reason string) *path.NATSConn {
		if n := natsConn.Load(); n != nil {
			return n
		}
		sw, ice := swp.Load(), icep.Load()
		if !g.Paths.NATS || sw == nil || ice == nil {
			return nil
		}
		fresh := path.NewNATS(sig)
		if !natsConn.CompareAndSwap(nil, fresh) {
			_ = fresh.Close()
			return natsConn.Load()
		}
		sw.Swap(fresh)
		sw.Notify(path.Event{Type: path.EventDegraded, Info: fresh.Path(), Reason: reason + ": using NATS packet relay"})
		ice.StopICE() // the pump keeps running to deliver pkt frames
		return fresh
	}
	cfg := path.ICEConfig{
		Servers: g.ICEServers, AllowRelay: g.Paths.Relay, Controlling: true, AutoRestart: true,
		InterfaceFilter: opt.Interfaces, IncludeLoopback: opt.IncludeLoopback, Net: opt.Net, Logger: opt.Logger,
		OnPkt: func(f signal.Frame) {
			if n := fallback("peer switched to NATS"); n != nil {
				n.Deliver(f.Pkt)
			}
		},
	}
	if g.Paths.NATS {
		cfg.OnFailed = func(reason string) { fallback(reason) }
	}
	ice, err := path.NewICE(cfg)
	if err != nil {
		return fail(err)
	}
	icep.Store(ice)
	if opt.OnICE != nil {
		opt.OnICE(ice)
	}
	if err := ice.Start(ctx, sig, &dev); err != nil {
		_ = ice.Close()
		return fail(err)
	}
	cleanup := func() { _ = ice.Close(); _ = sig.Close() }

	timeout := opt.ICETimeout
	if timeout == 0 {
		timeout = ICETimeout
	}
	var base path.PathConn = ice
	var waitErr error
	if opt.ForceNATS {
		waitErr = errors.New("edgewire: ICE skipped (ForceNATS)")
	} else {
		waitErr = ice.Wait(ctx, timeout)
	}
	if err := waitErr; err != nil {
		if ctx.Err() != nil {
			cleanup()
			return nil, ctx.Err()
		}
		if !g.Paths.NATS {
			cleanup()
			return nil, &ErrNoPath{RelayNotEntitled: !g.Paths.Relay}
		}
		ice.StopICE() // pump keeps running to deliver pkt frames
		n := path.NewNATS(sig)
		natsConn.Store(n)
		base = n
	}

	if g.Paths.NATS && natsConn.Load() == nil {
		sw := path.NewSwitch(base)
		swp.Store(sw)
		base = sw
	}
	mc := path.NewMeter(path.NewRate(base, g.Limits.Mbps))
	s, err := session.Dial(ctx, session.Config{
		Key: opt.Key, Signed: sg, Grant: g, Path: mc, Meter: mc,
		Compatibility: opt.Compatibility,
		Curves:        opt.Curves, Logger: opt.Logger, Now: opt.Now,
		OnClose: []func(){cleanup},
	})
	if err != nil {
		cleanup() // session.Dial closed the path; this stops the pump and signaler
		return nil, err
	}
	return s, nil
}

// checkGrant verifies the grant against the required trust store and the
// caller's expectations about which device and scope it is for.
func checkGrant(sg grant.SignedGrant, opt Options) (*grant.Grant, error) {
	if opt.Trust == nil {
		return nil, errors.New("edgewire: client.Options.Trust is required")
	}
	g, err := opt.Trust.VerifyWithPolicy(sg, opt.Compatibility)
	if err != nil {
		return nil, err
	}
	if opt.Device != "" && g.Dev != opt.Device {
		return nil, fmt.Errorf("%w: grant is for device %q, not the requested %q", grant.ErrInvalid, g.Dev, opt.Device)
	}
	if opt.Scope != "" && g.Scope != opt.Scope {
		return nil, fmt.Errorf("%w: grant scope %q, expected %q", grant.ErrInvalid, g.Scope, opt.Scope)
	}
	if err := g.CheckApplication(opt.Application, opt.Compatibility); err != nil {
		return nil, err
	}
	return g, nil
}
