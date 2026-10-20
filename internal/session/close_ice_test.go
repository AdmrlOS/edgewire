package session

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/stdnet"
)

type pendingTURNNet struct {
	transport.Net
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (n *pendingTURNNet) DialTCP(string, *net.TCPAddr, *net.TCPAddr) (transport.TCPConn, error) {
	n.once.Do(func() { close(n.started) })
	<-n.release
	return nil, errors.New("fixture dial released")
}

// Real QUIC and real loopback ICE stay usable while optional TURN gathering
// waits. Completion must not wait for that unused candidate's TCP connect.
func TestCloseAfterFinalResponseWithPendingTURN(t *testing.T) {
	n0, err := stdnet.NewNet()
	if err != nil {
		t.Fatal(err)
	}
	n := &pendingTURNNet{Net: n0, started: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	defer release.Do(func() { close(n.release) })
	cp, err := path.NewICE(path.ICEConfig{IncludeLoopback: true, Controlling: true, Net: n, AllowRelay: true, Servers: []grant.ICEServer{{URLs: []string{"turns:127.0.0.1:443?transport=tcp"}, Username: "test", Credential: "test"}}})
	if err != nil {
		t.Fatal(err)
	}
	dp, err := path.NewICE(path.ICEConfig{IncludeLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { release.Do(func() { close(n.release) }); cp.Close(); dp.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, ds := signal.NewMemPair()
	if err = dp.Start(ctx, ds, nil); err != nil {
		t.Fatal(err)
	}
	info, _ := dp.Local()
	if err = cp.Start(ctx, cs, &info); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*path.ICEPath{cp, dp} {
		if err = p.Wait(ctx, 5*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-n.started:
	case <-ctx.Done():
		t.Fatal("TURN dial never began")
	}
	p := mustPair(t, pairOpts{paths: func(testing.TB) (path.PathConn, path.PathConn) { return cp, dp }})
	go func() {
		s, _, err := p.dev.AcceptStream(ctx)
		if err != nil {
			return
		}
		s.Write([]byte("EXIT=0"))
		s.(interface{ CloseWrite() error }).CloseWrite()
	}()
	s, err := p.cli.OpenStream(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}
	var b [6]byte
	if _, err = io.ReadFull(s, b[:]); err != nil || string(b[:]) != "EXIT=0" {
		t.Fatalf("response %q %v", b, err)
	}
	s.Close()
	done := make(chan struct{})
	go func() { p.cli.Close(OK, "exec complete"); close(done) }()
	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
		t.Error("final response received, but session Close blocked behind unused TURN TCP dial")
	}
	release.Do(func() { close(n.release) })
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not recover after dial release")
	}
	// The detached Pion teardown must still finish after the OS dial returns.
	deadline := time.After(3 * time.Second)
	for {
		select {
		case _, ok := <-cp.Events():
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("ICE teardown leaked after dial release")
		}
	}
}
