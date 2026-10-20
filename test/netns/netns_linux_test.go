//go:build linux

package netns

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/client"
	"github.com/AdmrlOS/edgewire/internal/forward"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/server"
	"github.com/AdmrlOS/edgewire/internal/session"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

// The test binary doubles as the per-namespace worker: the parent re-executes
// it through `ip netns exec` with EW_NETNS_ROLE set, because sockets belong
// to the namespace of the thread that creates them and pion creates its own.

const roleEnv = "EW_NETNS_ROLE"

func TestMain(m *testing.M) {
	switch os.Getenv(roleEnv) {
	case "":
		os.Exit(m.Run())
	case "device":
		os.Exit(runWorker(runDevice))
	case "client":
		os.Exit(runWorker(runClient))
	default:
		fmt.Fprintln(os.Stderr, "bad", roleEnv)
		os.Exit(2)
	}
}

// config is what the parent hands both workers through a file.
type config struct {
	Signed    grant.SignedGrant  `json:"signed"`
	ClientKey []byte             `json:"client_key"`
	DeviceKey []byte             `json:"device_key"`
	KID       string             `json:"kid"`
	IssuerPub identity.PublicKey `json:"issuer_pub"`
}

// event is one JSON line a worker prints on stdout.
type event struct {
	Ev     string `json:"ev"`
	Path   string `json:"path,omitempty"`
	Local  string `json:"local,omitempty"` // selected pair, "type addr"
	Remote string `json:"remote,omitempty"`
	Blocks int64  `json:"blocks,omitempty"`
	Err    string `json:"err,omitempty"`
}

var outMu sync.Mutex

func emit(e event) {
	outMu.Lock()
	defer outMu.Unlock()
	b, _ := json.Marshal(e)
	fmt.Println(string(b))
}

func runWorker(f func(ctx context.Context, cfg config, dir string) error) int {
	dir := os.Getenv("EW_NETNS_DIR")
	raw, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := f(ctx, cfg, dir); err != nil {
		emit(event{Ev: "error", Err: err.Error()})
		return 1
	}
	return 0
}

// pipeSignaler carries signal.Frame as JSON lines over a stream socket.
// The device's ICEInfo (the ew.open reply the backend would carry) is the
// first line the client reads.
type pipeSignaler struct {
	c   net.Conn
	wmu sync.Mutex
	in  chan signal.Frame
}

func newPipeSignaler(c net.Conn, br *bufio.Reader) *pipeSignaler {
	p := &pipeSignaler{c: c, in: make(chan signal.Frame, 256)}
	go func() {
		defer close(p.in)
		for {
			line, err := br.ReadBytes('\n')
			if err != nil {
				return
			}
			var f signal.Frame
			if json.Unmarshal(line, &f) == nil {
				p.in <- f
			}
		}
	}()
	return p
}

func (p *pipeSignaler) writeLine(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	p.wmu.Lock()
	defer p.wmu.Unlock()
	_, err = p.c.Write(append(b, '\n'))
	return err
}

func (p *pipeSignaler) Send(_ context.Context, f signal.Frame) error { return p.writeLine(f) }
func (p *pipeSignaler) Recv(ctx context.Context) (signal.Frame, error) {
	select {
	case f, ok := <-p.in:
		if !ok {
			return signal.Frame{}, signal.ErrClosed
		}
		return f, nil
	case <-ctx.Done():
		return signal.Frame{}, ctx.Err()
	}
}
func (p *pipeSignaler) Close() error { return p.c.Close() }

func dialBroker(dir, role string) (net.Conn, *bufio.Reader, error) {
	c, err := net.Dial("unix", filepath.Join(dir, "broker.sock"))
	if err != nil {
		return nil, nil, err
	}
	if _, err := fmt.Fprintln(c, role); err != nil {
		return nil, nil, err
	}
	return c, bufio.NewReader(c), nil
}

func notLoopback(name string) bool { return name != "lo" }

// logger writes debug logs to stderr when EW_NETNS_DEBUG is set.
func logger() *slog.Logger {
	if os.Getenv("EW_NETNS_DEBUG") == "" {
		return nil
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func selected(p *path.ICEPath) (local, remote string) {
	cp, err := p.Agent().GetSelectedCandidatePair()
	if err != nil || cp == nil {
		return "", ""
	}
	return cp.Local.Type().String() + " " + cp.Local.Address(), cp.Remote.Type().String() + " " + cp.Remote.Address()
}

func runDevice(ctx context.Context, cfg config, dir string) error {
	issuerOK := grant.NewTrustStore()
	if err := issuerOK.Add(cfg.KID, grant.ScopeStandard, cfg.IssuerPub); err != nil {
		return err
	}
	key, err := identity.Unmarshal(cfg.DeviceKey)
	if err != nil {
		return err
	}
	conn, br, err := dialBroker(dir, "device")
	if err != nil {
		return err
	}
	sig := newPipeSignaler(conn, br)

	ln, err := net.Listen("tcp", "127.0.0.1:0") // lo is up in every namespace
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	ts := forward.Targets{"echo": {ID: "echo", Kind: forward.KindTCP, Address: ln.Addr().String()}}

	g, err := issuerOK.Verify(cfg.Signed)
	if err != nil {
		return err
	}
	var ice *path.ICEPath
	s, err := server.Accept(ctx, cfg.Signed, sig, ts, server.Options{
		Trust: issuerOK, Key: key, DeviceID: g.Dev, Interfaces: notLoopback, Logger: logger(),
		OnICE:  func(p *path.ICEPath) { ice = p },
		Answer: func(r signal.OpenReply) error { return sig.writeLine(r.ICE) },
	})
	if err != nil {
		return err
	}
	l, r := selected(ice)
	emit(event{Ev: "up", Path: s.Path().Kind.String(), Local: l, Remote: r})
	// Report the pair again whenever it changes until the session ends.
	go func() {
		last := l + r
		for {
			select {
			case <-s.Done():
				return
			case <-time.After(250 * time.Millisecond):
			}
			if l, r := selected(ice); l != "" && l+r != last {
				last = l + r
				emit(event{Ev: "pair", Path: s.Path().Kind.String(), Local: l, Remote: r})
			}
		}
	}()
	<-s.Done()
	return nil
}

func runClient(ctx context.Context, cfg config, dir string) error {
	issuerOK := grant.NewTrustStore()
	if err := issuerOK.Add(cfg.KID, grant.ScopeStandard, cfg.IssuerPub); err != nil {
		return err
	}
	key, err := identity.Unmarshal(cfg.ClientKey)
	if err != nil {
		return err
	}
	conn, br, err := dialBroker(dir, "client")
	if err != nil {
		return err
	}
	line, err := br.ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("reading device answer: %w", err)
	}
	var info signal.ICEInfo
	if err := json.Unmarshal(line, &info); err != nil {
		return err
	}
	sig := newPipeSignaler(conn, br)

	var ice *path.ICEPath
	s, err := client.Dial(ctx, cfg.Signed, info, sig, client.Options{
		Key: key, Trust: issuerOK, Interfaces: notLoopback, Logger: logger(), ICETimeout: 20 * time.Second,
		OnICE: func(p *path.ICEPath) { ice = p },
	})
	if err != nil {
		return err
	}
	defer s.Close(session.OK, "")
	l, r := selected(ice)
	emit(event{Ev: "up", Path: s.Path().Kind.String(), Local: l, Remote: r})

	// 1 MiB through the NAT, checked byte for byte.
	st, err := s.OpenStream(ctx, "echo")
	if err != nil {
		return err
	}
	want := make([]byte, 1<<20)
	rand.Read(want)
	go st.Write(want)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(st, got); err != nil {
		return fmt.Errorf("bulk echo: %w", err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("bulk echo corrupted")
	}
	st.Close()
	emit(event{Ev: "bulk_ok"})

	// A numbered echo stream stays open for the rest of the run so that
	// commands from the parent (restart) can be checked against it.
	lc, err := s.OpenStream(ctx, "echo")
	if err != nil {
		return err
	}
	var mu sync.Mutex
	var blocks int64
	var streamErr error
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		blk := make([]byte, 1024)
		for i := uint64(0); ; i++ {
			select {
			case <-stop:
				lc.(*session.Stream).CloseWrite()
				return
			default:
			}
			binary.BigEndian.PutUint64(blk, i)
			if _, err := lc.Write(blk); err != nil {
				mu.Lock()
				streamErr = err
				mu.Unlock()
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		blk := make([]byte, 1024)
		for i := uint64(0); ; i++ {
			if _, err := io.ReadFull(lc, blk); err != nil {
				if err != io.EOF {
					mu.Lock()
					streamErr = err
					mu.Unlock()
				}
				return
			}
			if binary.BigEndian.Uint64(blk) != i {
				mu.Lock()
				streamErr = fmt.Errorf("block %d came back as %d", i, binary.BigEndian.Uint64(blk))
				mu.Unlock()
				return
			}
			mu.Lock()
			blocks = int64(i) + 1
			mu.Unlock()
		}
	}()
	snapshot := func() (int64, string) {
		mu.Lock()
		defer mu.Unlock()
		if streamErr != nil {
			return blocks, streamErr.Error()
		}
		return blocks, ""
	}

	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		switch strings.TrimSpace(in.Text()) {
		case "restart":
			if err := ice.Restart(); err != nil {
				return err
			}
			emit(event{Ev: "restarted"})
		case "status":
			b, e := snapshot()
			l, r := selected(ice)
			emit(event{Ev: "status", Blocks: b, Err: e, Path: s.Path().Kind.String(), Local: l, Remote: r})
		case "stop":
			close(stop)
			wg.Wait()
			b, e := snapshot()
			emit(event{Ev: "done", Blocks: b, Err: e})
			return nil
		}
	}
	return nil
}

// ---- parent side ----

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("netns test needs root")
	}
	for _, bin := range []string{"ip", "iptables", "sh"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not installed", bin)
		}
	}
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
}

func setupTopology(t *testing.T) {
	t.Helper()
	needRoot(t)
	run(t, "sh", "setup.sh", "up")
	t.Cleanup(func() { exec.Command("sh", "setup.sh", "down").Run() })
	// Sanity: the NAT really is in the way. The device must not be able to
	// reach the client's private address.
	if err := exec.Command("ip", "netns", "exec", "ewdev", "ping", "-c1", "-W1", "10.77.0.2").Run(); err == nil {
		t.Fatal("device can reach the client's private address; topology has no NAT")
	}
}

type worker struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	events chan event
	stderr *bytes.Buffer
}

func (w *worker) say(s string) { fmt.Fprintln(w.stdin, s) }

// next waits for an event of the given kind.
func (w *worker) next(t *testing.T, ev string, within time.Duration) event {
	t.Helper()
	timeout := time.After(within)
	for {
		select {
		case e, ok := <-w.events:
			if !ok {
				t.Fatalf("worker exited waiting for %q\nstderr: %s", ev, w.stderr)
			}
			if e.Ev == "error" {
				t.Fatalf("worker error: %s\nstderr: %s", e.Err, w.stderr)
			}
			if e.Ev == ev {
				return e
			}
		case <-timeout:
			t.Fatalf("no %q event within %v\nstderr: %s", ev, within, w.stderr)
		}
	}
}

func startWorker(t *testing.T, ns, role, dir string) *worker {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", ns, self)
	cmd.Env = append(os.Environ(), roleEnv+"="+role, "EW_NETNS_DIR="+dir)
	if os.Getenv("EW_NETNS_DEBUG") != "" {
		cmd.Env = append(cmd.Env, "EW_NETNS_DEBUG=1")
	}
	w := &worker{cmd: cmd, events: make(chan event, 64), stderr: &bytes.Buffer{}}
	cmd.Stderr = w.stderr
	if w.stdin, err = cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer close(w.events)
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			var e event
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				w.events <- e
			}
		}
	}()
	t.Cleanup(func() {
		w.stdin.Close()
		cmd.Process.Kill()
		cmd.Wait()
	})
	return w
}

// broker pairs the two workers' signalling sockets and copies bytes between
// them. It stands in for the backend and NATS, which the namespaces cannot
// see (and need not: only signalling goes through it).
func broker(t *testing.T, dir string) {
	t.Helper()
	ln, err := net.Listen("unix", filepath.Join(dir, "broker.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conns := map[string]net.Conn{}
		for len(conns) < 2 {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Read the role line a byte at a time: anything buffered past
			// it would be lost to the copy loops below.
			var role []byte
			for len(role) < 16 {
				var b [1]byte
				if _, err := c.Read(b[:]); err != nil || b[0] == '\n' {
					break
				}
				role = append(role, b[0])
			}
			conns[string(role)] = c
		}
		go io.Copy(conns["client"], conns["device"])
		go io.Copy(conns["device"], conns["client"])
	}()
}

func startSession(t *testing.T) (cli, dev *worker) {
	t.Helper()
	setupTopology(t)
	dir := t.TempDir()
	env := testkit.NewEnv([]string{"echo"}, nil)
	ck, _ := env.ClientKey.Marshal()
	dk, _ := env.DeviceKey.Marshal()
	raw, err := json.Marshal(config{Signed: env.Signed, ClientKey: ck, DeviceKey: dk, KID: env.Issuer.KID, IssuerPub: env.Issuer.Key.Public()})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	broker(t, dir)
	dev = startWorker(t, "ewdev", "device", dir)
	cli = startWorker(t, "ewcli", "client", dir)
	return cli, dev
}

func wantPair(t *testing.T, who, got, wantType, wantAddr string) {
	t.Helper()
	if !strings.HasPrefix(got, wantType+" ") || !strings.Contains(got, wantAddr) {
		t.Fatalf("%s selected %q, want %s %s", who, got, wantType, wantAddr)
	}
}

// A session across a masquerading NAT using only host candidates: the
// device learns the client as a peer-reflexive candidate on the NAT's
// public address.
func TestSessionThroughNAT(t *testing.T) {
	cli, dev := startSession(t)
	cu := cli.next(t, "up", 40*time.Second)
	du := dev.next(t, "up", 10*time.Second)
	if cu.Path != "direct" || du.Path != "direct" {
		t.Fatalf("paths: client %q device %q", cu.Path, du.Path)
	}
	wantPair(t, "client local", cu.Local, "host", "10.77.0.2")
	wantPair(t, "client remote", cu.Remote, "host", "192.0.2.2")
	wantPair(t, "device remote", du.Remote, "prflx", "192.0.2.1") // the NAT's public address
	cli.next(t, "bulk_ok", 30*time.Second)
	time.Sleep(time.Second) // let the numbered stream run
	cli.say("stop")
	d := cli.next(t, "done", 10*time.Second)
	if d.Err != "" || d.Blocks < 20 {
		t.Fatalf("numbered stream: %+v", d)
	}
	t.Logf("client %s (%s) <-> device %s (remote %s), %d numbered blocks", cu.Local, cu.Remote, du.Local, du.Remote, d.Blocks)
}

// The client's address changes underneath a live session (10.77.0.2 moves to
// 10.77.0.3, as on a DHCP renewal or a Wi-Fi roam) and an ICE restart moves
// QUIC to the new tuple with the stream in flight.
func TestAddressChangeThroughNAT(t *testing.T) {
	cli, dev := startSession(t)
	cli.next(t, "up", 40*time.Second)
	dev.next(t, "up", 10*time.Second)
	cli.next(t, "bulk_ok", 30*time.Second)

	status := func() event { cli.say("status"); return cli.next(t, "status", 10*time.Second) }
	var before event
	for i := 0; i < 40; i++ {
		if before = status(); before.Blocks >= 20 || before.Err != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if before.Err != "" || before.Blocks < 20 {
		t.Fatalf("before: %+v", before)
	}

	run(t, "ip", "-n", "ewcli", "addr", "add", "10.77.0.3/24", "dev", "eth0")
	run(t, "ip", "-n", "ewcli", "addr", "del", "10.77.0.2/24", "dev", "eth0")
	cli.say("restart")
	cli.next(t, "restarted", 10*time.Second)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("client stderr:\n%s\ndevice stderr:\n%s", cli.stderr, dev.stderr)
		}
	})

	deadline := time.Now().Add(40 * time.Second)
	var after event
	for {
		after = status()
		if strings.Contains(after.Local, "10.77.0.3") && after.Blocks > before.Blocks+40 {
			break
		}
		if after.Err != "" {
			t.Fatalf("in-flight stream broke across the address change: %s", after.Err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("no recovery on the new address: before %+v after %+v", before, after)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if after.Path != "direct" {
		t.Fatalf("path %q after restart", after.Path)
	}
	cli.say("stop")
	d := cli.next(t, "done", 10*time.Second)
	if d.Err != "" {
		t.Fatalf("stream error: %s", d.Err)
	}
	t.Logf("address 10.77.0.2 -> 10.77.0.3: %d blocks before, %d after, selected %s", before.Blocks, d.Blocks, after.Local)
}
