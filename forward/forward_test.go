package forward

import (
	"context"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestValidate(t *testing.T) {
	cmd := func(context.Context) *exec.Cmd { return exec.Command("true") }
	ok := Targets{
		"http": {ID: "http", Kind: KindTCP, Address: "127.0.0.1:8080"},
		"v6":   {ID: "v6", Kind: KindTCP, Address: "[::1]:8080"},
		"lh":   {ID: "lh", Kind: KindUDP, Address: "localhost:9000"},
		"sock": {ID: "sock", Kind: KindUnix, Address: "/run/app.sock"},
		"lan":  {ID: "lan", Kind: KindTCP, Address: "10.0.0.5:22", AllowLAN: true},
		"ssh":  {ID: "ssh", Kind: KindStdio, Cmd: cmd},
	}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]Target{
		"lan no flag":   {ID: "x", Kind: KindTCP, Address: "10.0.0.5:22"},
		"public":        {ID: "x", Kind: KindUDP, Address: "8.8.8.8:53"},
		"hostname":      {ID: "x", Kind: KindTCP, Address: "example.com:80"},
		"unspecified":   {ID: "x", Kind: KindTCP, Address: "0.0.0.0:80"},
		"no port":       {ID: "x", Kind: KindTCP, Address: "127.0.0.1"},
		"relative unix": {ID: "x", Kind: KindUnix, Address: "app.sock"},
		"stdio no cmd":  {ID: "x", Kind: KindStdio},
		"unknown kind":  {ID: "x", Kind: "icmp", Address: "127.0.0.1:1"},
	}
	for name, tg := range bad {
		if (Targets{"x": tg}).Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if (Targets{"a": {ID: "b", Kind: KindTCP, Address: "127.0.0.1:1"}}).Validate() == nil {
		t.Error("key/id mismatch accepted")
	}
	if !ok.Allow("http") || ok.Allow("nope") {
		t.Error("Allow")
	}
}

func TestDialRefusesNonLoopbackWithoutAllowLAN(t *testing.T) {
	// A target that slipped past Validate (e.g. DNS rebinding) is still
	// refused at dial time by the Control hook.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	var lanIP string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() {
			lanIP = ipn.IP.String()
			break
		}
	}
	if lanIP == "" {
		t.Skip("no non-loopback interface")
	}
	ln2, err := net.Listen("tcp", net.JoinHostPort(lanIP, "0"))
	if err != nil {
		t.Skip(err)
	}
	defer ln2.Close()
	tg := Target{ID: "x", Kind: KindTCP, Address: ln2.Addr().String()}
	if _, err := tg.dialer().DialContext(context.Background(), "tcp", tg.Address); err == nil {
		t.Fatal("dialled a LAN address without allow_lan")
	}
	tg.AllowLAN = true
	c, err := tg.dialer().DialContext(context.Background(), "tcp", tg.Address)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestPipeHalfClose(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	go Pipe(a2, b1)
	go func() { a1.Write([]byte("ping")) }()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(b2, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("%q %v", buf, err)
	}
	b2.Close()
	a1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := a1.Read(buf); err == nil {
		t.Fatal("expected EOF after peer close")
	}
}

func TestNetwork(t *testing.T) {
	if Network("/run/x.sock") != "unix" || Network("127.0.0.1:1") != "tcp" {
		t.Fatal("Network")
	}
}

func TestAckPlainConn(t *testing.T) {
	a, _ := net.Pipe()
	if ack(a) != nil {
		t.Fatal("plain conn needs no ack")
	}
}

func TestUnixTargetPath(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.sock")
	if (Targets{"s": {ID: "s", Kind: KindUnix, Address: p}}).Validate() != nil {
		t.Fatal("absolute unix path rejected")
	}
}
