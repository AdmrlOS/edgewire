package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/backend"
	"github.com/AdmrlOS/edgewire/forward"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/server"
	"github.com/AdmrlOS/edgewire/signal"
	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
)

func TestUsageErrors(t *testing.T) {
	ctx := context.Background()
	for _, args := range [][]string{nil, {"bogus"}, {"forward"}, {"forward", "-session", "x", "-key-dir", "y", "only-one"}, {"stdio", "-session", "/nonexistent", "-key-dir", "/x", "t"}} {
		if run(ctx, args) == nil {
			t.Errorf("%v accepted", args)
		}
	}
	bad := filepath.Join(t.TempDir(), "s.json")
	os.WriteFile(bad, []byte("{not json"), 0o600)
	tf := filepath.Join(t.TempDir(), "trust.json")
	os.WriteFile(tf, testkit.NewEnv([]string{"t"}, nil).TrustJSON(), 0o600)
	if run(ctx, []string{"stdio", "-session", bad, "-key-dir", t.TempDir(), "-trust", tf, "t"}) == nil {
		t.Fatal("bad session file accepted")
	}
	// -trust is mandatory (L7).
	if err := run(ctx, []string{"stdio", "-session", bad, "-key-dir", t.TempDir(), "t"}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("missing -trust accepted: %v", err)
	}
}

func TestForwardAgainstDevice(t *testing.T) {
	ns, err := natsserver.NewServer(&natsserver.Options{Port: -1, NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go ns.Start()
	if !ns.ReadyForConnections(10 * time.Second) {
		t.Fatal("nats")
	}
	defer ns.Shutdown()

	// device-side echo target
	eln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer eln.Close()
	go func() {
		for {
			c, err := eln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()

	env := testkit.NewEnv([]string{"web"}, nil)
	dnc, _ := nats.Connect(ns.ClientURL())
	defer dnc.Close()
	dsig, err := signal.NewNATS(dnc, signal.SideDevice, testkit.Dev, env.Grant.SID)
	if err != nil {
		t.Fatal(err)
	}
	answer := make(chan signal.ICEInfo, 1)
	go func() {
		s, err := server.Accept(context.Background(), env.Signed, dsig, forward.Targets{"web": {ID: "web", Kind: forward.KindTCP, Address: eln.Addr().String()}},
			server.Options{Trust: env.Trust, Key: env.DeviceKey, IncludeLoopback: true, Answer: func(i signal.ICEInfo) error { answer <- i; return nil }})
		if err == nil {
			t.Cleanup(func() { s.Close(0, "") })
		}
	}()

	dir := t.TempDir()
	if err := env.ClientKey.Save(dir, "client.key"); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(backend.SessionResponse{SignedGrant: env.Signed, DeviceICE: <-answer, NATSURLs: []string{ns.ClientURL()}})
	sf := filepath.Join(dir, "session.json")
	os.WriteFile(sf, b, 0o600)
	tf := filepath.Join(dir, "trust.json")
	os.WriteFile(tf, env.TrustJSON(), 0o600)

	pl, _ := net.Listen("tcp", "127.0.0.1:0")
	laddr := pl.Addr().String()
	pl.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"forward", "-loopback", "-session", sf, "-key-dir", dir, "-trust", tf, "-device", testkit.Dev, laddr, "web"})
	}()

	var c net.Conn
	for i := 0; i < 100; i++ {
		if c, err = net.Dial("tcp", laddr); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("proxy"))
	buf := make([]byte, 5)
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "proxy" {
		t.Fatalf("%q %v", buf, err)
	}
	c.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ewproxy did not stop")
	}
}
