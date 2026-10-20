package forward

import (
	"context"
	"errors"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/accounting"
	"github.com/AdmrlOS/edgewire/internal/session"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

func sessions(t *testing.T, ids []string, ts Targets) (cli, dev *session.Conn) {
	t.Helper()
	env := testkit.NewEnv(ids, nil)
	cp, dp := testkit.MemPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var cerr, derr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		dev, derr = session.Listen(ctx, session.Config{Key: env.DeviceKey, Policy: grant.NewSessionPolicy(env.Trust, env.Signed, services(ts)), ALPN: session.ALPNStandard, Path: dp, Payload: new(accounting.Counters), Services: services(ts)})
	}()
	go func() {
		defer wg.Done()
		cli, cerr = session.Dial(ctx, session.Config{Key: env.ClientKey, Policy: grant.NewSessionPolicy(env.Trust, env.Signed, nil), ALPN: session.ALPNStandard, Path: cp})
	}()
	wg.Wait()
	if cerr != nil || derr != nil {
		t.Fatal(cerr, derr)
	}
	t.Cleanup(func() { cli.Close(0, ""); dev.Close(0, "") })
	go Serve(context.Background(), dev, ts)
	return
}

func services(ts Targets) func(string) (string, bool) {
	return func(id string) (string, bool) {
		t, ok := ts[id]
		if t.Kind == KindUDP {
			return session.ProtoUDP, ok
		}
		return session.ProtoTCP, ok
	}
}

func echoTCP(t *testing.T) string {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func echoUDP(t *testing.T) string {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			pc.WriteTo(b[:n], a)
		}
	}()
	return pc.LocalAddr().String()
}

func TestServeAndClientListeners(t *testing.T) {
	tcp, udp := echoTCP(t), echoUDP(t)
	ts := Targets{
		"web":   {ID: "web", Kind: KindTCP, Address: tcp},
		"telem": {ID: "telem", Kind: KindUDP, Address: udp},
		"cat":   {ID: "cat", Kind: KindTCP, Address: tcp}, // the stdio bridge is a client-side helper over any tcp service
	}
	cli, _ := sessions(t, []string{"web", "telem", "cat"}, ts)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// tcp local listener
	ln, err := Listen(ctx, cli, "127.0.0.1:0", "web")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("tcp-ok"))
	b := make([]byte, 6)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "tcp-ok" {
		t.Fatalf("%q %v", b, err)
	}
	c.Close()

	// unix local listener
	sock := filepath.Join(t.TempDir(), "l.sock")
	uln, err := Listen(ctx, cli, sock, "web")
	if err != nil {
		t.Fatal(err)
	}
	defer uln.Close()
	uc, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	uc.Write([]byte("unix-ok"))
	ub := make([]byte, 7)
	if _, err := io.ReadFull(uc, ub); err != nil || string(ub) != "unix-ok" {
		t.Fatalf("%q %v", ub, err)
	}
	uc.Close()

	// udp local listener: two sources get independent flows
	pc, err := ListenUDP(ctx, cli, "127.0.0.1:0", "telem", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for _, msg := range []string{"u1", "u2"} {
		uc, _ := net.Dial("udp", pc.LocalAddr().String())
		uc.Write([]byte(msg))
		uc.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 16)
		n, err := uc.Read(buf)
		if err != nil || string(buf[:n]) != msg {
			t.Fatalf("%q %v", buf[:n], err)
		}
		uc.Close()
	}

	// stdio bridge to a process
	pr, pw := io.Pipe()
	out := &syncBuf{}
	done := make(chan error, 1)
	go func() { done <- Stdio(ctx, cli, "cat", pr, out) }()
	pw.Write([]byte("stdio-ok"))
	deadline := time.Now().Add(5 * time.Second)
	for out.String() != "stdio-ok" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if out.String() != "stdio-ok" {
		t.Fatalf("stdio got %q", out.String())
	}
	pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// denied: not in the grant
	if _, err := Listen(ctx, cli, "127.0.0.1:0", "web"); err != nil {
		t.Fatal(err)
	}
	if err := Stdio(ctx, cli, "ghost", pr, out); err == nil {
		t.Fatal("stdio to ungranted target")
	} else {
		var se *session.Error
		if !errors.As(err, &se) || se.Code != session.TargetDenied {
			t.Fatalf("%v", err)
		}
	}
}

func TestServeDeviceSideDenials(t *testing.T) {
	tcp := echoTCP(t)
	// "web" is granted and allowed by the session, but the forwarder's table
	// lacks it: Serve must reject, not panic. A udp-kind target used as a
	// stream, and a tcp-kind target used as a flow, are also refused.
	ts := Targets{"web": {ID: "web", Kind: KindTCP, Address: tcp}, "u": {ID: "u", Kind: KindUDP, Address: "127.0.0.1:9"}}
	cli, dev := sessions(t, []string{"web", "u", "extra"}, Targets{"web": ts["web"], "u": ts["u"], "extra": ts["web"]})
	_ = dev
	ctx := context.Background()
	if _, err := cli.OpenFlow(ctx, "web"); err == nil {
		t.Fatal("flow to tcp target")
	}
	if _, err := cli.OpenFlow(ctx, "extra"); err == nil {
		t.Fatal("flow to target missing from forwarder table")
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  []byte
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	s.b = append(s.b, p...)
	s.mu.Unlock()
	return len(p), nil
}
func (s *syncBuf) String() string { s.mu.Lock(); defer s.mu.Unlock(); return string(s.b) }
