// Package forward connects session streams and flows to local targets on the
// device (tcp, udp, unix, stdio) and exposes local listeners on the client.
package forward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AdmrlOS/edgewire/session"
)

// Kind of a device target.
type Kind string

const (
	KindTCP   Kind = "tcp"
	KindUDP   Kind = "udp"
	KindUnix  Kind = "unix"
	KindStdio Kind = "stdio"
)

// Target is one entry of the device allowlist (RFC section 9).
type Target struct {
	ID      string
	Kind    Kind
	Address string
	// AllowLAN permits non-loopback tcp/udp addresses. Without it the dial is
	// refused even if DNS later resolves the name elsewhere.
	AllowLAN bool
	// Cmd builds the process for a stdio target. Stdio targets are built-ins
	// compiled into the device, never configured by customers.
	Cmd func(ctx context.Context) *exec.Cmd
}

// Targets is the device allowlist keyed by target id. Absent means denied.
type Targets map[string]Target

// Validate checks every entry.
func (ts Targets) Validate() error {
	for id, t := range ts {
		if id != t.ID {
			return fmt.Errorf("forward: target key %q != id %q", id, t.ID)
		}
		if err := t.validate(); err != nil {
			return fmt.Errorf("forward: target %q: %w", id, err)
		}
	}
	return nil
}

func (t Target) validate() error {
	switch t.Kind {
	case KindTCP, KindUDP:
		host, port, err := net.SplitHostPort(t.Address)
		if err != nil || port == "" {
			return errors.New("address must be host:port")
		}
		if !t.AllowLAN && !isLoopbackHost(host) {
			return errors.New("non-loopback address requires allow_lan")
		}
	case KindUnix:
		if !filepath.IsAbs(t.Address) {
			return errors.New("unix address must be absolute")
		}
	case KindStdio:
		if t.Cmd == nil {
			return errors.New("stdio target needs a command")
		}
	default:
		return fmt.Errorf("unknown kind %q", t.Kind)
	}
	return nil
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Allow adapts the allowlist (intersected with the grant's targets by the
// server) to session.Config.Allow.
func (ts Targets) Allow(id string) bool { _, ok := ts[id]; return ok }

func (t Target) dialer() *net.Dialer {
	d := &net.Dialer{Timeout: 5 * time.Second}
	if !t.AllowLAN {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil || !isLoopbackHost(host) {
				return fmt.Errorf("forward: %s is not loopback", address)
			}
			return nil
		}
	}
	return d
}

// DefaultMaxStdio is the default cap on concurrent stdio processes per
// Serve call, i.e. per session.
const DefaultMaxStdio = 8

// ServeOptions tunes Serve.
type ServeOptions struct {
	// MaxStdio caps concurrent stdio target processes for the session
	// (default DefaultMaxStdio). Streams beyond it are rejected with Busy,
	// so one client cannot fork-bomb the device through a shell target.
	MaxStdio int
}

// Serve accepts streams and flows from a device-side session until it ends.
// ctx cancellation stops accepting; in-flight streams run to completion.
func Serve(ctx context.Context, s session.Session, ts Targets) error {
	return ServeWith(ctx, s, ts, ServeOptions{})
}

// ServeWith is Serve with options.
func ServeWith(ctx context.Context, s session.Session, ts Targets, o ServeOptions) error {
	if o.MaxStdio <= 0 {
		o.MaxStdio = DefaultMaxStdio
	}
	slots := make(chan struct{}, o.MaxStdio)
	errc := make(chan error, 2)
	go func() { errc <- serveStreams(ctx, s, ts, slots) }()
	go func() { errc <- serveFlows(ctx, s, ts) }()
	err := <-errc
	return err
}

func serveStreams(ctx context.Context, s session.Session, ts Targets, slots chan struct{}) error {
	for {
		c, id, err := s.AcceptStream(ctx)
		if err != nil {
			return err
		}
		go func() {
			t, ok := ts[id]
			if !ok {
				_ = session.Reject(c, session.TargetDenied)
				return
			}
			if t.Kind == KindStdio {
				select {
				case slots <- struct{}{}:
					defer func() { <-slots }()
				default:
					_ = session.Reject(c, session.Busy)
					return
				}
			}
			ServeStream(ctx, c, t)
		}()
	}
}

// ServeStream connects an accepted stream to t and pipes until either ends.
func ServeStream(ctx context.Context, c net.Conn, t Target) {
	if t.Kind == KindStdio {
		serveStdio(ctx, c, t)
		return
	}
	network := string(t.Kind)
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	up, err := t.dialer().DialContext(dctx, network, t.Address)
	if err != nil {
		_ = session.Reject(c, session.TargetUnreachable)
		return
	}
	if err := ack(c); err != nil {
		_ = up.Close()
		return
	}
	Pipe(c, up)
}

// stdioWaitDelay bounds how long Wait lingers for output pipes after the
// process is gone (a grandchild that escaped the group could hold them).
const stdioWaitDelay = 2 * time.Second

func serveStdio(ctx context.Context, c net.Conn, t Target) {
	cmd := t.Cmd(ctx)
	ownGroup(cmd)
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = stdioWaitDelay
	}
	if cmd.Cancel != nil { // built with CommandContext: cancel kills the group, not just the leader
		cmd.Cancel = func() error { killGroup(cmd); return nil }
	}
	// Output goes through a plain writer so that Wait owns that copy: once
	// the leader exits, Wait gives the output WaitDelay to drain and then
	// closes the pipe, even if a child that escaped the group still holds it.
	// Input is copied by hand because Wait cannot interrupt a read on the
	// session stream; closing c below does.
	cmd.Stdout = c
	in, err := cmd.StdinPipe()
	if err != nil || cmd.Start() != nil {
		_ = session.Reject(c, session.TargetUnreachable)
		return
	}
	if err := ack(c); err != nil {
		killGroup(cmd)
		_ = cmd.Wait()
		return
	}
	done := make(chan struct{})
	go func() { // client -> process
		defer close(done)
		_, _ = io.Copy(in, &killOnError{r: c, kill: func() { killGroup(cmd) }})
		_ = in.Close()
	}()
	_ = cmd.Wait()
	killGroup(cmd) // the leader is gone: take any children with it
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = c.Close() // releases the input copy
	<-done
}

// killOnError reads from the client stream and, on a read error that is not
// a clean end of input (a reset stream or a dead session), kills the target:
// nobody is left to read its output. A clean EOF is a half-close and lets the
// process finish.
type killOnError struct {
	r    io.Reader
	kill func()
}

func (k *killOnError) Read(p []byte) (int, error) {
	n, err := k.r.Read(p)
	if err != nil && err != io.EOF {
		k.kill()
	}
	return n, err
}

func serveFlows(ctx context.Context, s session.Session, ts Targets) error {
	for {
		r, err := s.AcceptFlow(ctx)
		if err != nil {
			return err
		}
		go func() {
			t, ok := ts[r.Target]
			if !ok || t.Kind != KindUDP {
				_ = r.Reject(session.TargetDenied)
				return
			}
			up, err := t.dialer().DialContext(ctx, "udp", t.Address)
			if err != nil {
				_ = r.Reject(session.TargetUnreachable)
				return
			}
			f, err := r.Accept()
			if err != nil {
				_ = up.Close()
				return
			}
			PipeFlow(ctx, f, up)
		}()
	}
}

// PipeFlow copies datagrams between a flow and a connected UDP conn.
func PipeFlow(ctx context.Context, f session.Flow, up net.Conn) {
	defer up.Close()
	defer f.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64<<10)
		for {
			n, err := up.Read(buf)
			if err != nil {
				return
			}
			_ = f.Send(buf[:n]) // too large or congested: dropped like UDP
		}
	}()
	go func() { <-done; _ = up.Close() }()
	for {
		p, err := f.Recv(ctx)
		if err != nil {
			return
		}
		if _, err := up.Write(p); err != nil {
			return
		}
	}
}

// Pipe copies both directions with half-close and closes both on return.
func Pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

// Network returns the local listen network for an address: "unix" for
// absolute paths, otherwise "tcp".
func Network(addr string) string {
	if strings.HasPrefix(addr, "/") {
		return "unix"
	}
	return "tcp"
}

// ack confirms an accepted session stream; plain conns need no ack.
func ack(c net.Conn) error {
	if a, ok := c.(interface{ Ack() error }); ok {
		return a.Ack()
	}
	return nil
}
