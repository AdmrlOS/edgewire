package path_test

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

// tsig is a scripted signaller: the test injects inbound frames and reads the
// frames the path sent.
type tsig struct {
	in  chan signal.Frame
	mu  sync.Mutex
	out []signal.Frame
}

func newTsig() *tsig { return &tsig{in: make(chan signal.Frame, 64)} }

func (s *tsig) Send(_ context.Context, f signal.Frame) error {
	s.mu.Lock()
	s.out = append(s.out, f)
	s.mu.Unlock()
	return nil
}

func (s *tsig) Recv(ctx context.Context) (signal.Frame, error) {
	select {
	case f := <-s.in:
		return f, nil
	case <-ctx.Done():
		return signal.Frame{}, ctx.Err()
	}
}

func (s *tsig) Close() error { return nil }

// restarts returns the restart frames sent so far, optionally for one generation.
func (s *tsig) restarts(g int) []signal.Frame {
	s.mu.Lock()
	defer s.mu.Unlock()
	var r []signal.Frame
	for _, f := range s.out {
		if f.T == signal.TRestart && (g < 0 || int(f.G) == g) {
			r = append(r, f)
		}
	}
	return r
}

func (s *tsig) count(t string, g uint32) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, f := range s.out {
		if f.T == t && f.G == g {
			n++
		}
	}
	return n
}

// fclock is a manual clock.
type fclock struct{ ns atomic.Int64 }

func newClock() *fclock {
	c := &fclock{}
	c.ns.Store(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	return c
}
func (c *fclock) Now() time.Time          { return time.Unix(0, c.ns.Load()) }
func (c *fclock) Advance(d time.Duration) { c.ns.Add(int64(d)) }

func creds(n int) (string, string) {
	return "uf" + strings.Repeat("x", 4) + string(rune('a'+n)), "pw" + strings.Repeat("y", 24) + string(rune('a'+n))
}

// gen0 builds a device-side path that has exchanged generation 0 with a
// scripted client, on a manual clock.
func gen0(t *testing.T) (p *path.ICEPath, s *tsig, clk *fclock) {
	t.Helper()
	var err error
	p, err = path.NewICE(path.ICEConfig{IncludeLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	clk = newClock()
	path.SetClock(p, clk.Now)
	s = newTsig()
	p.WaitGathered(context.Background(), path.GatherWait)
	if err := p.Start(context.Background(), s, nil); err != nil {
		t.Fatal(err)
	}
	u, pw := creds(0)
	s.in <- signal.Frame{T: signal.TRestart, G: 0, Ufrag: u, Pwd: pw}
	waitFor(t, "gen 0 credentials", func() bool { return len(s.restarts(0)) >= 1 })
	return
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	waitForWithin(t, 4*time.Second, what, ok)
}

func waitForWithin(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func quiet(t *testing.T, what string, bad func() bool) {
	t.Helper()
	time.Sleep(150 * time.Millisecond)
	if bad() {
		t.Fatal(what)
	}
}

// 4.1 rule 2, g == cur+1: accept, move to g, answer with own restart{g}.
func TestGenAcceptsCurPlusOneAndAnswers(t *testing.T) {
	p, s, clk := gen0(t)
	clk.Advance(2 * time.Second)
	u, pw := creds(1)
	s.in <- signal.Frame{T: signal.TRestart, G: 1, Ufrag: u, Pwd: pw}
	waitFor(t, "answer for g=1", func() bool { return len(s.restarts(1)) >= 1 })
	if p.Generation() != 1 || p.Restarts() != 1 {
		t.Fatalf("gen %d restarts %d", p.Generation(), p.Restarts())
	}
	a, b := s.restarts(0)[0], s.restarts(1)[0]
	if a.Ufrag == b.Ufrag || a.Pwd == b.Pwd {
		t.Fatal("generation 1 reused generation 0 credentials")
	}
}

// 4.1 rule 2: g > cur+1 is ignored (no jumps); g < cur is ignored.
func TestGenIgnoresSkippedAndOldGenerations(t *testing.T) {
	p, s, clk := gen0(t)
	u, pw := creds(3)
	s.in <- signal.Frame{T: signal.TRestart, G: 3, Ufrag: u, Pwd: pw}
	s.in <- signal.Frame{T: signal.TRestart, G: 2, Ufrag: u, Pwd: pw}
	quiet(t, "skipped generation accepted", func() bool { return p.Generation() != 0 || len(s.restarts(2)) > 0 || len(s.restarts(3)) > 0 })
	clk.Advance(2 * time.Second)
	u1, pw1 := creds(1)
	s.in <- signal.Frame{T: signal.TRestart, G: 1, Ufrag: u1, Pwd: pw1}
	waitFor(t, "g=1", func() bool { return p.Generation() == 1 })
	clk.Advance(2 * time.Second)
	u9, pw9 := creds(9)
	s.in <- signal.Frame{T: signal.TRestart, G: 0, Ufrag: u9, Pwd: pw9}
	quiet(t, "older generation accepted", func() bool { return p.Generation() != 1 || p.Restarts() != 1 })
}

// 4.1 rule 2: g == cur with different credentials than recorded is ignored; a
// repeat with the recorded credentials changes nothing but resends our own.
func TestGenSameGenerationFrames(t *testing.T) {
	p, s, clk := gen0(t)
	clk.Advance(2 * time.Second)
	u, pw := creds(1)
	s.in <- signal.Frame{T: signal.TRestart, G: 1, Ufrag: u, Pwd: pw}
	waitFor(t, "g=1", func() bool { return len(s.restarts(1)) == 1 })
	own := s.restarts(1)[0]

	u2, pw2 := creds(2)
	s.in <- signal.Frame{T: signal.TRestart, G: 1, Ufrag: u2, Pwd: pw2}
	quiet(t, "different credentials for a known generation had an effect", func() bool {
		return p.Restarts() != 1 || len(s.restarts(1)) != 1
	})

	clk.Advance(time.Second)
	s.in <- signal.Frame{T: signal.TRestart, G: 1, Ufrag: u, Pwd: pw} // idempotent repeat
	waitFor(t, "resend of own restart", func() bool { return len(s.restarts(1)) == 2 })
	again := s.restarts(1)[1]
	if again.Ufrag != own.Ufrag || again.Pwd != own.Pwd {
		t.Fatal("repeat answered with new credentials")
	}
	if p.Generation() != 1 || p.Restarts() != 1 {
		t.Fatalf("repeat changed state: gen %d restarts %d", p.Generation(), p.Restarts())
	}
	// Replies to repeats are bounded: answering each other's repeats must not loop.
	for i := 0; i < 20; i++ {
		clk.Advance(time.Second)
		s.in <- signal.Frame{T: signal.TRestart, G: 1, Ufrag: u, Pwd: pw}
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(s.restarts(1)); n > 5 {
		t.Fatalf("%d replies to repeated frames", n)
	}
}

// 4.1 rule 3: one new remote restart per second, at most five per 30 s; frames
// that only set credentials or repeat a generation do not count.
func TestGenRemoteRestartAcceptRate(t *testing.T) {
	p, s, clk := gen0(t)
	send := func(g int) {
		u, pw := creds(g)
		s.in <- signal.Frame{T: signal.TRestart, G: uint32(g), Ufrag: u, Pwd: pw}
	}
	// The generation 0 credentials above did not count toward the limit.
	send(1)
	waitFor(t, "g=1", func() bool { return p.Generation() == 1 })
	clk.Advance(500 * time.Millisecond)
	send(2) // too soon
	quiet(t, "second restart within 1 s accepted", func() bool { return p.Generation() != 1 })
	clk.Advance(600 * time.Millisecond)
	send(2) // 1.1 s after the first
	waitFor(t, "g=2 after 1 s", func() bool { return p.Generation() == 2 })
	for g := 3; g <= 5; g++ {
		clk.Advance(1100 * time.Millisecond)
		send(g)
		gg := g
		waitFor(t, "accept", func() bool { return p.Generation() == uint32(gg) })
	}
	// Five accepted within 4.4 s: the sixth within 30 s is refused.
	clk.Advance(1100 * time.Millisecond)
	send(6)
	quiet(t, "sixth restart within 30 s accepted", func() bool { return p.Generation() != 5 })
	clk.Advance(30 * time.Second)
	send(6)
	waitFor(t, "accepted after the window", func() bool { return p.Generation() == 6 })
}

// 4.1 rule 1 and 4: a local restart moves to cur+1 at once; while it is
// unanswered a second trigger resends the SAME credentials instead of
// restarting again, and the resend cadence is 1 s x3 then 3 s.
func TestGenLocalRestartAndSameCredentialResend(t *testing.T) {
	cli, _, csig, _ := connectedPair(t, testkit.NewNetChange(t), path.ICEConfig{})
	// The device is cut off from signalling: nothing answers.
	csig.down.Store(true)
	path.LocalRestart(cli, "test")
	if cli.Generation() != 1 {
		t.Fatalf("gen %d", cli.Generation())
	}
	first := csig.restartsSent(1)
	if len(first) != 1 {
		t.Fatalf("%d restart frames for g=1", len(first))
	}
	path.LocalRestart(cli, "again") // second trigger while unanswered
	if cli.Generation() != 1 || cli.Restarts() != 1 {
		t.Fatalf("second trigger started another generation: gen %d restarts %d", cli.Generation(), cli.Restarts())
	}
	rs := csig.restartsSent(1)
	if len(rs) != 2 || rs[1].Ufrag != rs[0].Ufrag || rs[1].Pwd != rs[0].Pwd {
		t.Fatalf("resend must reuse credentials: %+v", rs)
	}
	// Cadence: wait for the periodic resends. At 1 s, 2 s, 3 s then 3 s gaps.
	t0 := time.Now()
	waitForWithin(t, 12*time.Second, "resends", func() bool { return len(csig.restartsSent(1)) >= 5 })
	el := time.Since(t0)
	if el < 5*time.Second || el > 8500*time.Millisecond { // 3 periodic resends at 1 s each, then one 3 s gap = 6 s
		t.Fatalf("resend cadence off: five frames after %v", el)
	}
	for _, f := range csig.restartsSent(1) {
		if f.Ufrag != rs[0].Ufrag || f.Pwd != rs[0].Pwd || f.G != 1 {
			t.Fatalf("resend with other credentials or generation: %+v", f)
		}
	}
}

// Resend on signalling reconnect repeats the same frame.
func TestGenResendOnReconnect(t *testing.T) {
	cli, _, csig, _ := connectedPair(t, testkit.NewNetChange(t), path.ICEConfig{})
	csig.down.Store(true)
	path.LocalRestart(cli, "test")
	csig.down.Store(false)
	before := len(csig.restartsSent(1))
	if err := cli.Resend(); err != nil {
		t.Fatal(err)
	}
	rs := csig.restartsSent(1)
	if len(rs) != before+1 || rs[len(rs)-1].Ufrag != rs[0].Ufrag {
		t.Fatalf("resend: %d frames, last %+v", len(rs), rs[len(rs)-1])
	}
}

// The device replays its candidates when it first learns the client's
// credentials (spec/paths.md section 4).
func TestGenDeviceReplaysCandidatesOnClientCredentials(t *testing.T) {
	p, err := path.NewICE(path.ICEConfig{IncludeLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	s := newTsig()
	p.WaitGathered(context.Background(), path.GatherWait)
	if err := p.Start(context.Background(), s, nil); err != nil {
		t.Fatal(err)
	}
	local, _ := p.Local()
	if len(local.Candidates) == 0 {
		t.Fatal("no candidates")
	}
	base := s.count(signal.TCand, 0)
	u, pw := creds(0)
	s.in <- signal.Frame{T: signal.TRestart, G: 0, Ufrag: u, Pwd: pw}
	waitFor(t, "replay", func() bool { return s.count(signal.TCand, 0) >= base+len(local.Candidates) })
}
