package e2e

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/client"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/path"
	"github.com/AdmrlOS/edgewire/server"
	"github.com/AdmrlOS/edgewire/session"
	"github.com/AdmrlOS/edgewire/signal"
)

// gateSig is a signalling channel that can be cut. While cut, frames are
// held (like NATS publishes buffered across a reconnect) and delivered in
// order when it is restored; with drop set they are lost instead (a stale TCP
// connection that accepted the bytes and never delivered them).
type gateSig struct {
	signal.Signaler
	mu   sync.Mutex
	cut  bool
	drop bool
	held []signal.Frame
}

func (g *gateSig) Send(ctx context.Context, f signal.Frame) error {
	g.mu.Lock()
	if g.cut {
		if !g.drop {
			g.held = append(g.held, f)
		}
		g.mu.Unlock()
		return nil
	}
	g.mu.Unlock()
	return g.Signaler.Send(ctx, f)
}

func (g *gateSig) setCut(cut, drop bool) {
	g.mu.Lock()
	g.cut, g.drop = cut, drop
	var held []signal.Frame
	if !cut {
		held, g.held = g.held, nil
	}
	g.mu.Unlock()
	for _, f := range held {
		_ = g.Signaler.Send(context.Background(), f)
	}
}

// recoveryBudget is how long a session may take to come back after its client
// changes network. The default preset's QUIC idle timeout is 30 s and QUIC's
// probe backoff makes the last seconds of that unusable, so recovery has to be
// well inside it. Before the fix ICE restarted only after Failed (20 s) and
// the stream came back at 28 s, 2 s from the idle timeout; with signalling
// trouble on top it did not come back.
const recoveryBudget = 25 * time.Second

// netChangeSession dials a session over a virtual LAN (no NATS grant path, as
// for a customer) whose client can change address.
func netChangeSession(t *testing.T) (*testkit.NetChange, *gateSig, session.Session, session.Session) {
	t.Helper()
	tcp, udp := tcpEcho(t), udpEcho(t)
	nc := testkit.NewNetChange(t)
	env := testkit.NewEnv([]string{"web", "telem"}, nil) // paths.nats=false, default preset
	cs, ds := signal.NewMemPair()
	gs := &gateSig{Signaler: cs}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	answer := make(chan signal.ICEInfo, 1)
	var dev, cli session.Session
	var derr, cerr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		dev, derr = server.Accept(ctx, env.Signed, ds, targetsFor(tcp, udp), server.Options{
			Trust: env.Trust, Key: env.DeviceKey, Net: nc.Dev,
			Answer: func(i signal.ICEInfo) error { answer <- i; return nil },
		})
		if derr != nil {
			close(answer)
		}
	}()
	go func() {
		defer wg.Done()
		info, ok := <-answer
		if !ok {
			return
		}
		cli, cerr = client.Dial(ctx, env.Signed, info, gs, client.Options{Key: env.ClientKey, Trust: env.Trust, Net: nc.Cli})
	}()
	wg.Wait()
	if derr != nil || cerr != nil || cli == nil {
		t.Fatalf("device=%v client=%v", derr, cerr)
	}
	t.Cleanup(func() { cli.Close(session.OK, ""); dev.Close(session.OK, "") })
	return nc, gs, cli, dev
}

func requireSurvives(t *testing.T, nc *testkit.NetChange, cli, dev session.Session, f *inflight, within time.Duration) {
	t.Helper()
	start := time.Now()
	nc.Move()
	go func() { // report the moment the session dies, for the failure message
		<-cli.Done()
		t.Logf("client session ended %v after the network change", time.Since(start).Round(100*time.Millisecond))
	}()
	f.progressed(t, 40, within)
	select {
	case <-cli.Done():
		t.Fatal("client session ended")
	case <-dev.Done():
		t.Fatal("device session ended")
	default:
	}
	info := cli.Path()
	if info.Kind != path.Direct || info.Local[:8] != "10.0.0.3" {
		t.Fatalf("path after move: %+v", info)
	}
	t.Logf("stream healthy on %s -> %s %v after the network change", info.Local, info.Remote, time.Since(start).Round(100*time.Millisecond))
}

// The client moves to another network mid-session: its old address goes dead
// and a new one appears. The session (a stream in flight, default preset, no
// NATS packet relay in the grant) must come back on the new address by itself.
func TestSessionSurvivesClientAddressChange(t *testing.T) {
	nc, _, cli, dev := netChangeSession(t)
	f := startInflight(t, cli, "web")
	f.progressed(t, 20, 5*time.Second)
	requireSurvives(t, nc, cli, dev, f, recoveryBudget)
	f.finish(t)
}

// Same, but signalling is down for the first seconds after the move (the
// client's NATS connection has to be re-established from the new network):
// restart frames sent meanwhile are held and delivered once it is back.
func TestSessionSurvivesAddressChangeWithSignallingOutage(t *testing.T) {
	nc, gs, cli, dev := netChangeSession(t)
	f := startInflight(t, cli, "web")
	f.progressed(t, 20, 5*time.Second)
	gs.setCut(true, false)
	time.AfterFunc(8*time.Second, func() { gs.setCut(false, false) })
	requireSurvives(t, nc, cli, dev, f, recoveryBudget)
	f.finish(t)
}

// Restart frames lost outright (accepted by a dead connection) must not wedge
// recovery: a later attempt has to be accepted by the device.
func TestSessionSurvivesAddressChangeWithLostRestartFrames(t *testing.T) {
	nc, gs, cli, dev := netChangeSession(t)
	f := startInflight(t, cli, "web")
	f.progressed(t, 20, 5*time.Second)
	gs.setCut(true, true)
	time.AfterFunc(12*time.Second, func() { gs.setCut(false, false) })
	requireSurvives(t, nc, cli, dev, f, recoveryBudget)
	f.finish(t)
}
