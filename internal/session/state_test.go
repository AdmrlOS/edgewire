package session

import (
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

// Every legal transition of spec/wire.md section 4 is accepted and every other
// pair is refused.
func TestMachineTransitionTable(t *testing.T) {
	legal := map[[2]State]bool{
		{StateIdle, StateOpening}: true, {StateOpening, StateICE}: true, {StateICE, StateHandshake}: true,
		{StateHandshake, StateAuth}: true, {StateAuth, StateEstablished}: true,
		{StateEstablished, StateRecovering}: true, {StateRecovering, StateEstablished}: true,
		{StateEstablished, StateClosing}: true, {StateRecovering, StateClosing}: true, {StateClosing, StateClosed}: true,
		// early failure
		{StateIdle, StateClosed}: true, {StateOpening, StateClosed}: true, {StateICE, StateClosed}: true,
		{StateHandshake, StateClosed}: true, {StateAuth, StateClosed}: true,
	}
	route := map[State][]State{ // a path from IDLE to each state
		StateIdle: nil, StateOpening: {StateOpening}, StateICE: {StateOpening, StateICE},
		StateHandshake:   {StateOpening, StateICE, StateHandshake},
		StateAuth:        {StateOpening, StateICE, StateHandshake, StateAuth},
		StateEstablished: {StateOpening, StateICE, StateHandshake, StateAuth, StateEstablished},
		StateRecovering:  {StateOpening, StateICE, StateHandshake, StateAuth, StateEstablished, StateRecovering},
		StateClosing:     {StateOpening, StateICE, StateHandshake, StateAuth, StateEstablished, StateClosing},
		StateClosed:      {StateOpening, StateICE, StateHandshake, StateAuth, StateEstablished, StateClosing, StateClosed},
	}
	for from := StateIdle; from <= StateClosed; from++ {
		for to := StateIdle; to <= StateClosed; to++ {
			m := NewMachine(nil)
			for _, s := range route[from] {
				if err := m.Move(s); err != nil {
					t.Fatalf("route to %v: %v", from, err)
				}
			}
			err := m.Move(to)
			idempotent := from == to && (to == StateClosing || to == StateClosed)
			want := legal[[2]State{from, to}] || idempotent
			if (err == nil) != want {
				t.Errorf("%v -> %v: err=%v, want legal=%v", from, to, err, want)
			}
			if err != nil && m.State() != from {
				t.Errorf("%v -> %v: refused move changed state to %v", from, to, m.State())
			}
		}
	}
}

func TestMachineObserverAndClose(t *testing.T) {
	var seen []State
	m := NewMachine(func(_, to State) { seen = append(seen, to) })
	for _, s := range []State{StateOpening, StateICE, StateHandshake, StateAuth, StateEstablished} {
		_ = m.Move(s)
	}
	m.Close()
	m.Close() // idempotent
	if len(seen) != 7 || seen[5] != StateClosing || seen[6] != StateClosed {
		t.Fatalf("observed %v", seen)
	}
	m2 := NewMachine(nil)
	_ = m2.Move(StateOpening)
	m2.Close() // early failure goes straight to CLOSED
	if m2.State() != StateClosed {
		t.Fatal(m2.State())
	}
}

func waitState(t *testing.T, c *Conn, want State) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if c.State() == want {
			return
		}
	}
	t.Fatalf("state %v, want %v", c.State(), want)
}

// A live session is ESTABLISHED, RECOVERING while the path layer reports the
// path lost, ESTABLISHED again on a usable path, CLOSED after close.
func TestSessionStateFollowsPathAndClose(t *testing.T) {
	evs := make(chan path.Event, 4)
	p := mustPair(t, pairOpts{paths: func(t testing.TB) (path.PathConn, path.PathConn) {
		c, d := testkit.MemPair(t)
		return &evPath{PathConn: c, ev: evs}, d
	}})
	if p.cli.State() != StateEstablished || p.dev.State() != StateEstablished {
		t.Fatalf("states %v %v", p.cli.State(), p.dev.State())
	}
	evs <- path.Event{Type: path.EventDegraded, Reason: "test"}
	waitState(t, p.cli, StateRecovering)
	evs <- path.Event{Type: path.EventPathChanged, Generation: 1}
	waitState(t, p.cli, StateEstablished)
	_ = p.cli.Close(OK, "")
	waitState(t, p.cli, StateClosed)
	waitState(t, p.dev, StateClosed)
}

// spec/wire.md 2.2 and 2.3: connection parameters from the resolved preset.
func TestQUICProfile(t *testing.T) {
	p := mustPair(t, pairOpts{})
	gp, err := p.env.Grant.Params()
	if err != nil {
		t.Fatal(err)
	}
	q := (&Config{HandshakeTimeout: 45 * time.Second}).qconfig(gp)
	switch {
	case q.HandshakeIdleTimeout != 10*time.Second, !q.EnableDatagrams, q.DisablePathMTUDiscovery, q.InitialPacketSize > 1200:
		t.Errorf("profile %+v", q)
	case q.MaxIncomingUniStreams != int64(gp.MaxIncomingStreams), q.MaxIncomingStreams != int64(gp.MaxIncomingStreams)+1:
		t.Errorf("stream limits uni=%d bidi=%d, params %d", q.MaxIncomingUniStreams, q.MaxIncomingStreams, gp.MaxIncomingStreams)
	case q.MaxIdleTimeout != gp.MaxIdleTimeout, q.KeepAlivePeriod != gp.KeepAlive:
		t.Errorf("timers %v %v", q.MaxIdleTimeout, q.KeepAlivePeriod)
	}
	if gp.MaxIdleTimeout != 30*time.Second || gp.KeepAlive != 10*time.Second || gp.MaxIncomingStreams != 256 {
		t.Errorf("default preset: %+v", gp)
	}
}
