package path

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
)

// An unresponsive TCP dial models the real pod -> public TURNS SYN timeout.
// Pion waits for gathering during Agent.Close; teardown must not hold up
// packet fallback while this connect is pending.
type blockedTURNNet struct {
	transport.Net
	started chan struct{}
	release chan struct{}
}

func (n *blockedTURNNet) DialTCP(string, *net.TCPAddr, *net.TCPAddr) (transport.TCPConn, error) {
	select {
	case n.started <- struct{}{}:
	default:
	}
	<-n.release
	return nil, errors.New("test: blocked TCP connect released")
}
func TestStopICEUnblocksPendingTURNTCPDial(t *testing.T) {
	fn, err := newFreshNet()
	if err != nil {
		t.Fatal(err)
	}
	n := &blockedTURNNet{Net: fn, started: make(chan struct{}, 4), release: make(chan struct{})}
	u, err := stun.ParseURI("turns:127.0.0.1:443?transport=tcp")
	if err != nil {
		t.Fatal(err)
	}
	u.Username, u.Password = "test", "test"
	a, err := ice.NewAgentWithOptions(ice.WithNet(n), ice.WithUrls([]*stun.URI{u}), ice.WithNetworkTypes([]ice.NetworkType{ice.NetworkTypeUDP4}), ice.WithCandidateTypes([]ice.CandidateType{ice.CandidateTypeRelay}))
	if err != nil {
		t.Fatal(err)
	}
	p := &ICEPath{agent: a}
	defer a.Close() // release the injected dial before joining Pion teardown
	released := false
	defer func() {
		if !released {
			close(n.release)
		}
	}()
	_ = a.OnCandidate(func(ice.Candidate) {})
	if err := a.GatherCandidates(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-n.started:
	case <-time.After(time.Second):
		t.Fatal("TURN dial never started")
	}
	done := make(chan struct{})
	go func() { p.StopICE(); close(done) }()
	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		t.Error("StopICE blocked behind a pending TURNS TCP connect; packet fallback cannot start")
	}
	// Pending teardown must finish once the underlying OS connect returns.
	// Repeat StopICE to also exercise the once guard under concurrent callers.
	for range 10 {
		p.StopICE()
	}
	close(n.release)
	released = true
	joined := make(chan struct{})
	go func() { _ = a.Close(); close(joined) }()
	select {
	case <-joined:
	case <-time.After(time.Second):
		t.Fatal("agent teardown did not finish after the pending connect returned")
	}
}
