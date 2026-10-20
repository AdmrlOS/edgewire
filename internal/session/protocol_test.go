package session

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/accounting"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/quic-go"
	"github.com/fxamacker/cbor/v2"
)

func ctx10(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

// successor signs a successor of the pair's current grant.
func successor(t *testing.T, p *pair, targets []string) grant.SignedGrant {
	t.Helper()
	nu := *grant.CurrentGrant(p.cli.Authorization())
	nu.Rev++
	nu.EXP += 60
	if targets != nil {
		nu.Targets = targets
	}
	sg, err := p.env.Issuer.Sign(&nu)
	if err != nil {
		t.Fatal(err)
	}
	return sg
}

// acceptFlows accepts every flow request the application would see.
func acceptFlows(c *Conn) {
	for {
		r, err := c.AcceptFlow(context.Background())
		if err != nil {
			return
		}
		_, _ = r.Accept()
	}
}

func code(err error) ErrorCode {
	var se *Error
	if errors.As(err, &se) {
		return se.Code
	}
	return 0xffff
}

// spec/grant.md section 5: after an upgrade the new services are immediately
// open; after a shrink the device aborts every stream and flow bound to a
// removed service within 1 s (STOP_SENDING and RESET_STREAM with
// TARGET_DENIED) and refuses new ones.
func TestUpgradeThenShrinkEffects(t *testing.T) {
	p := mustPair(t, pairOpts{targets: []string{"echo", "udp"}, allow: func(s string) bool { return s == "echo" || s == "udp" || s == "tcp2" }})
	go echoServer(p.dev)
	go acceptFlows(p.dev)
	ctx := ctx10(t)
	if _, err := p.cli.OpenStream(ctx, "tcp2"); code(err) != TargetDenied {
		t.Fatalf("service outside the grant: %v", err)
	}
	if err := p.cli.RenewGrant(ctx, successor(t, p, []string{"echo", "tcp2", "udp"})); err != nil {
		t.Fatal(err)
	}
	if got := grant.CurrentGrant(p.dev.Authorization()).Rev; got != 2 {
		t.Fatalf("device rev %d", got)
	}
	s2, err := p.cli.OpenStream(ctx, "tcp2") // immediately open
	if err != nil {
		t.Fatal(err)
	}
	f, err := p.cli.OpenFlow(ctx, "udp")
	if err != nil {
		t.Fatal(err)
	}
	s1, err := p.cli.OpenStream(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}
	// Shrink: tcp2 and udp go away, echo stays.
	start := time.Now()
	if err := p.cli.RenewGrant(ctx, successor(t, p, []string{"echo"})); err != nil {
		t.Fatal(err)
	}
	s2.SetReadDeadline(time.Now().Add(time.Second))
	_, err = s2.Read(make([]byte, 1))
	if code(err) != TargetDenied || time.Since(start) > time.Second {
		t.Fatalf("aborted stream: %v after %v", err, time.Since(start))
	}
	if _, err := s2.Write([]byte("x")); err == nil {
		t.Fatal("write on a shrunk stream succeeded")
	}
	select {
	case <-time.After(time.Second):
		t.Fatal("flow on a removed service not closed within 1 s")
	case <-func() chan struct{} {
		ch := make(chan struct{})
		go func() {
			for {
				p.dev.fmu.Lock()
				n := len(p.dev.flows)
				p.dev.fmu.Unlock()
				if n == 0 {
					close(ch)
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
		return ch
	}():
	}
	_ = f
	// New ones are refused; the surviving stream still works.
	if _, err := p.cli.OpenStream(ctx, "tcp2"); code(err) != TargetDenied {
		t.Fatalf("new stream to a removed service: %v", err)
	}
	if _, err := p.cli.OpenFlow(ctx, "udp"); code(err) != TargetDenied {
		t.Fatalf("new flow to a removed service: %v", err)
	}
	s1.Write([]byte("ok"))
	b := make([]byte, 2)
	if _, err := io.ReadFull(s1, b); err != nil || string(b) != "ok" {
		t.Fatalf("surviving stream: %q %v", b, err)
	}
}

// spec/grant.md section 5 rule 6 and wire.md 6.4: an added service the
// binding does not offer rejects the whole successor with TARGET_DENIED,
// renew_denied{code}; the old grant stays in force and the session continues.
func TestUpgradeToUnavailableServiceKeepsSession(t *testing.T) {
	p := mustPair(t, pairOpts{})
	go echoServer(p.dev)
	ctx := ctx10(t)
	err := p.cli.RenewGrant(ctx, successor(t, p, []string{"echo", "ghost", "tcp2", "udp"}))
	if code(err) != TargetDenied {
		t.Fatalf("got %v, want TARGET_DENIED", err)
	}
	if grant.CurrentGrant(p.cli.Authorization()).Rev != 1 || grant.CurrentGrant(p.dev.Authorization()).Rev != 1 || len(grant.CurrentGrant(p.dev.Authorization()).Targets) != 3 {
		t.Fatal("a denied upgrade changed the grant")
	}
	// The same rev is still available: the rejected successor never counted.
	if err := p.cli.RenewGrant(ctx, successor(t, p, nil)); err != nil {
		t.Fatalf("renewal after a denied upgrade: %v", err)
	}
	s, err := p.cli.OpenStream(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}

// spec/grant.md section 5 rule 3, device side: a stale superset is refused
// even when its exp is still in the future and a signature is genuine.
func TestStaleSupersetReplayRefusedByDevice(t *testing.T) {
	p := mustPair(t, pairOpts{targets: []string{"echo", "udp"}, allow: func(s string) bool { return s == "echo" || s == "udp" || s == "tcp2" }})
	ctx := ctx10(t)
	superset := successor(t, p, []string{"echo", "tcp2", "udp"})
	if err := p.cli.RenewGrant(ctx, superset); err != nil {
		t.Fatal(err)
	}
	if err := p.cli.RenewGrant(ctx, successor(t, p, []string{"echo"})); err != nil { // shrink, rev 3
		t.Fatal(err)
	}
	// Bypass the client's own check to prove the device refuses it.
	if err := p.cli.writeCtrl(Msg{T: MsgRenew, Renew: &superset}); err != nil {
		t.Fatal(err)
	}
	select {
	case n := <-p.cli.renewCh:
		if n.Kind != NoticeRenewDenied || n.Code != GrantInvalid {
			t.Fatalf("%+v", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no verdict")
	}
	if got := grant.CurrentGrant(p.dev.Authorization()).Targets; len(got) != 1 {
		t.Fatalf("device targets %v", got)
	}
}

// spec/grant.md section 5 rule 7: the 17th upgrade is LIMIT_EXCEEDED.
func TestSeventeenthUpgradeOnWire(t *testing.T) {
	names := make([]string, 0, 20)
	for i := 0; i < 20; i++ {
		names = append(names, "s"+string(rune('a'+i)))
	}
	p := mustPair(t, pairOpts{targets: names[:1], allow: func(s string) bool { return s != "ghost" }})
	ctx := ctx10(t)
	for i := 2; i <= 17; i++ {
		if err := p.cli.RenewGrant(ctx, successor(t, p, names[:i])); err != nil {
			t.Fatalf("upgrade %d: %v", i-1, err)
		}
	}
	err := p.cli.RenewGrant(ctx, successor(t, p, names[:18]))
	if code(err) != LimitExceeded {
		t.Fatalf("17th upgrade: %v", err)
	}
	if err := p.cli.RenewGrant(ctx, successor(t, p, nil)); err != nil {
		t.Fatalf("renewal after the limit: %v", err)
	}
}

func rawStream(t *testing.T, p *pair, open StreamOpen) StreamResult {
	t.Helper()
	qs, err := p.cli.q.OpenStreamSync(ctx10(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(qs, open); err != nil {
		t.Fatal(err)
	}
	var r StreamResult
	qs.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := ReadFrame(qs, &r, maxOpenMsg); err != nil {
		t.Fatal(err)
	}
	return r
}

// spec/wire.md section 7.1: mode 0 toward a udp service and mode 1 toward a
// tcp service are RELIABILITY_UNSUPPORTED (13); so is any unknown mode and,
// until phase 2, a message stream.
func TestStreamModeMatrix(t *testing.T) {
	p := mustPair(t, pairOpts{})
	go echoServer(p.dev)
	for _, c := range []struct {
		target string
		mode   uint8
		want   ErrorCode
		ok     bool
	}{
		{"echo", 0, 0, true},
		{"echo", 1, RelUnsupported, false},
		{"echo", 2, RelUnsupported, false},
		{"echo", 255, RelUnsupported, false},
		{"udp", 0, RelUnsupported, false},
		{"nope", 0, TargetDenied, false},
	} {
		r := rawStream(t, p, StreamOpen{Target: c.target, Mode: c.mode})
		if r.OK != c.ok || r.Code != c.want {
			t.Errorf("%s mode %d: %+v, want ok=%v code=%v", c.target, c.mode, r, c.ok, c.want)
		}
	}
	// The API refuses the same way.
	if _, err := p.cli.OpenStream(ctx10(t), "udp"); code(err) != RelUnsupported {
		t.Fatalf("OpenStream to a udp service: %v", err)
	}
	if _, err := p.cli.OpenStream(ctx10(t), "echo", WithMessageMode()); code(err) != RelUnsupported {
		t.Fatalf("message stream to a tcp service: %v", err)
	}
}

// spec/wire.md section 8.1: rel is required; a flow toward a tcp service is
// refused with 13, so is an unknown class; deadline arrives in phase 2.
func TestFlowOpenRelMatrix(t *testing.T) {
	p := mustPair(t, pairOpts{})
	for i, c := range []struct {
		target, rel string
		want        ErrorCode
		ok          bool
	}{
		{"udp", RelLossy, 0, true},
		{"udp", "", RelUnsupported, false},
		{"udp", "bogus", RelUnsupported, false},
		{"udp", RelDeadline, RelUnsupported, false},
		{"echo", RelLossy, RelUnsupported, false},
		{"ghost", RelLossy, TargetDenied, false},
	} {
		id := uint64(100 + i)
		ch := make(chan FlowResult, 1)
		p.cli.fmu.Lock()
		p.cli.waiters[id] = ch
		p.cli.fmu.Unlock()
		if err := p.cli.writeCtrl(Msg{T: MsgFlowOpen, FlowOpen: &FlowOpen{FlowID: id, Target: c.target, Rel: c.rel}}); err != nil {
			t.Fatal(err)
		}
		if c.ok {
			r, err := p.dev.AcceptFlow(ctx10(t))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.Accept(); err != nil {
				t.Fatal(err)
			}
		}
		select {
		case r := <-ch:
			if r.OK != c.ok || r.Code != c.want || (c.ok && r.Rel != RelLossy) {
				t.Errorf("%s/%q: %+v", c.target, c.rel, r)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s/%q: no flow_result", c.target, c.rel)
		}
	}
	if _, err := p.cli.OpenFlow(ctx10(t), "echo"); code(err) != RelUnsupported {
		t.Fatalf("OpenFlow to a tcp service: %v", err)
	}
}

// spec/wire.md section 8.1: a result that does not echo rel means the device
// does not know the class: the client closes the flow and reports 13.
func TestClientRejectsResultWithoutRel(t *testing.T) {
	p := mustPair(t, pairOpts{})
	go func() {
		r, err := p.dev.AcceptFlow(context.Background())
		if err == nil {
			// An old-style answer: ok, no rel.
			p.dev.fmu.Lock()
			delete(p.dev.pendingFlows, r.id)
			p.dev.fmu.Unlock()
			_ = p.dev.writeCtrl(Msg{T: MsgFlowResult, FlowResult: &FlowResult{FlowID: r.id, OK: true}})
		}
	}()
	if _, err := p.cli.OpenFlow(ctx10(t), "udp"); code(err) != RelUnsupported {
		t.Fatalf("got %v", err)
	}
}

// spec/wire.md section 8.2 and paths.md section 9: flow id 0 is the kick; the
// receiver drops it without effect; one kick per new generation, none for
// generation 0.
func TestKickPerGeneration(t *testing.T) {
	evs := make(chan path.Event, 4)
	var mc path.PathConn
	p := mustPair(t, pairOpts{paths: func(t testing.TB) (path.PathConn, path.PathConn) {
		c, d := testkit.MemPair(t)
		mc = &evPath{PathConn: c, ev: evs}
		return mc, d
	}})
	rx := collectFlows(p.dev)
	_ = rx
	send := func(gen uint32) {
		evs <- path.Event{Type: path.EventPathChanged, Info: path.Info{Kind: path.Direct}, Generation: gen}
	}
	waitFor := func(cond func() bool, what string) {
		t.Helper()
		for i := 0; i < 200; i++ {
			if cond() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal(what)
	}
	send(0) // the first connection: no kick
	time.Sleep(100 * time.Millisecond)
	if p.cli.Stats().KicksSent != 0 {
		t.Fatal("kick for generation 0")
	}
	send(1)
	waitFor(func() bool { return p.dev.Stats().KicksRecv == 1 }, "kick not received")
	send(1) // the same generation again (e.g. a pair change): not repeated
	send(2)
	waitFor(func() bool { return p.dev.Stats().KicksRecv == 2 }, "second generation kick not received")
	time.Sleep(100 * time.Millisecond)
	if cs, ds := p.cli.Stats(), p.dev.Stats(); cs.KicksSent != 2 || ds.KicksRecv != 2 || ds.DatagramsRecv != 0 || ds.Flows != 0 {
		t.Fatalf("client %+v device %+v", cs.KicksSent, ds)
	}
	if _, err := p.cli.Ping(ctx10(t)); err != nil {
		t.Fatal(err)
	}
	// Unknown flow ids are dropped as well.
	_ = p.cli.q.SendDatagram([]byte{0x3f})
	time.Sleep(50 * time.Millisecond)
	if _, err := p.cli.Ping(ctx10(t)); err != nil {
		t.Fatal(err)
	}
}

// evPath injects path events.
type evPath struct {
	path.PathConn
	ev chan path.Event
}

func (e *evPath) Events() <-chan path.Event { return e.ev }

// spec/wire.md section 6.5: stats carries app_tx, app_rx, wire_tx, wire_rx and
// streams; the CBOR keys are exactly those.
func TestStatsMessageFields(t *testing.T) {
	b, err := grant.Marshal(PeerStats{AppTx: 1, AppRx: 2, WireTx: 3, WireRx: 4, Streams: 5})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]uint64
	if err := cbor.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if len(m) != 5 || m["app_tx"] != 1 || m["app_rx"] != 2 || m["wire_tx"] != 3 || m["wire_rx"] != 4 || m["streams"] != 5 {
		t.Fatalf("%v", m)
	}
	// And it travels: the peer reports the sender's totals.
	p := mustPair(t, pairOpts{devMod: func(c *Config) {
		c.StatsInterval = 50 * time.Millisecond
		m := path.NewMeter(c.Path)
		c.Path, c.Meter = m, m
	}})
	go echoServer(p.dev)
	s, err := p.cli.OpenStream(ctx10(t), "echo")
	if err != nil {
		t.Fatal(err)
	}
	s.Write(make([]byte, 700))
	io.ReadFull(s, make([]byte, 700))
	for i := 0; ; i++ {
		st := p.cli.Stats()
		if st.PeerAppRx == 700 && st.PeerAppTx == 700 && st.PeerWireTx > 700 && st.PeerWireRx > 700 {
			break
		}
		if i > 100 {
			t.Fatalf("peer stats %+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// spec/wire.md section 6.2: hello carries lib_version and an empty caps array.
func TestHelloCapsEmptyArray(t *testing.T) {
	b, err := grant.Marshal(Msg{T: MsgHello, Hello: &Hello{LibVersion: LibVersion, Caps: []string{}}})
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Hello map[string]cbor.RawMessage `cbor:"hello"`
	}
	if err := cbor.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if string(m.Hello["caps"]) != string([]byte{0x80}) {
		t.Fatalf("caps %x", m.Hello["caps"])
	}
	p := mustPair(t, pairOpts{})
	for i := 0; p.cli.peerLib.Load().(string) == "" && i < 100; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if p.cli.peerLib.Load().(string) != LibVersion {
		t.Fatal("no hello")
	}
}

// spec/wire.md section 7.4: unidirectional streams are enabled; one of an
// unknown kind is refused with STOP_SENDING 0x100.
func TestUnknownUniStreamRefused(t *testing.T) {
	p := mustPair(t, pairOpts{})
	us, err := p.cli.q.OpenUniStreamSync(ctx10(t))
	if err != nil {
		t.Fatal(err)
	}
	us.Write([]byte{0x7f, 0x01, 'x'})
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, err = us.Write(make([]byte, 1024))
		var se *quic.StreamError
		if errors.As(err, &se) {
			if se.ErrorCode != quic.StreamErrorCode(DeadlineExpired) {
				t.Fatalf("code %#x", se.ErrorCode)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no STOP_SENDING: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// spec/wire.md section 9.2: stream reset codes map to EdgeWire codes, unknown
// values >= 0x100 to a generic stream error.
func TestStreamResetCodesMapped(t *testing.T) {
	p := mustPair(t, pairOpts{})
	for _, c := range []struct {
		reset quic.StreamErrorCode
		want  ErrorCode
	}{{quic.StreamErrorCode(ServiceClosed), ServiceClosed}, {quic.StreamErrorCode(DeadlineExpired), DeadlineExpired},
		{quic.StreamErrorCode(MessageTooLarge), MessageTooLarge}, {quic.StreamErrorCode(TargetDenied), TargetDenied}, {0x1ff, Internal}} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			s, _, err := p.dev.AcceptStream(context.Background())
			if err == nil {
				s.(*Stream).Ack()
				time.Sleep(100 * time.Millisecond) // let the result frame out before the reset
				s.(*Stream).qs.CancelWrite(c.reset)
			}
		}()
		s, err := p.cli.OpenStream(ctx10(t), "echo")
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Read(make([]byte, 8))
		if code(err) != c.want {
			t.Errorf("reset %#x: %v, want %v", uint64(c.reset), err, c.want)
		}
		<-done
	}
}

// spec/wire.md section 11.1: only application payload is metered, once, in
// the device's view (rx = client to service, tx = service to client), by the
// path class in force when it is counted; wire counters differ and are
// diagnostics.
func TestPayloadMeteringCountsOnlyPayload(t *testing.T) {
	kind := &atomic.Int32{}
	var pays *accounting.Counters
	p := mustPair(t, pairOpts{
		paths: func(t testing.TB) (path.PathConn, path.PathConn) {
			c, d := testkit.MemPair(t)
			return c, &kindPath{PathConn: d, kind: kind}
		},
		devMod: func(c *Config) { pays = c.Payload.(*accounting.Counters); c.Meter = nil },
	})
	go echoServer(p.dev)
	ctx := ctx10(t)
	s, err := p.cli.OpenStream(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 5000)
	s.Write(payload)
	if _, err := io.ReadFull(s, make([]byte, 5000)); err != nil {
		t.Fatal(err)
	}
	if rx, tx := pays.Total(false), pays.Total(true); rx != 5000 || tx != 5000 {
		t.Fatalf("rx %d tx %d, want 5000 each (no framing, acks or handshake)", rx, tx)
	}
	// Keepalive/control traffic adds nothing.
	for i := 0; i < 5; i++ {
		p.cli.Ping(ctx)
	}
	p.cli.Kick()
	time.Sleep(100 * time.Millisecond)
	if pays.Total(false) != 5000 || pays.Total(true) != 5000 {
		t.Fatalf("control traffic or the kick was metered: %+v", pays)
	}
	// A path change: later bytes are attributed to the new class.
	kind.Store(int32(path.RelayUDP))
	s.Write(payload[:100])
	io.ReadFull(s, make([]byte, 100))
	got := map[[2]string]uint64{}
	for _, route := range []string{"direct", "relay_udp", "relay_tls"} {
		got[[2]string{route, "tx"}] = pays.Bytes(route, true)
		got[[2]string{route, "rx"}] = pays.Bytes(route, false)
	}
	if got[[2]string{"direct", "rx"}] != 5000 || got[[2]string{"direct", "tx"}] != 5000 || got[[2]string{"relay_udp", "rx"}] != 100 || got[[2]string{"relay_udp", "tx"}] != 100 {
		t.Fatalf("%v", got)
	}
	// Datagram flows are counted per message, once.
	type opened struct {
		f   Flow
		err error
	}
	oc := make(chan opened, 1)
	go func() { f, err := p.cli.OpenFlow(ctx, "udp"); oc <- opened{f, err} }()
	req, err := p.dev.AcceptFlow(ctx)
	if err != nil {
		t.Fatal(err)
	}
	df, _ := req.Accept()
	o := <-oc
	if o.err != nil {
		t.Fatal(o.err)
	}
	f := o.f
	for i := 0; i < 10; i++ {
		f.Send(make([]byte, 300))
	}
	for i := 0; i < 10; i++ {
		rc, cancel := context.WithTimeout(ctx, 2*time.Second)
		if _, err := df.Recv(rc); err != nil {
			t.Fatal(err)
		}
		cancel()
	}
	df.Send(make([]byte, 50))
	if st := p.dev.Stats(); st.AppRx != 5000+100+3000 || st.AppTx != 5000+100+50 {
		t.Fatalf("app rx %d tx %d", st.AppRx, st.AppTx)
	}
}

type kindPath struct {
	path.PathConn
	kind *atomic.Int32
}

func (k *kindPath) Path() path.Info { return path.Info{Kind: path.Kind(k.kind.Load())} }

var _ = net.ErrClosed

// spec/wire.md section 6.4: expiring is sent at two thirds of the life and
// again at the repeat interval until a successor is accepted.
func TestExpiringNoticeRepeats(t *testing.T) {
	old := expiringRepeat
	expiringRepeat = 200 * time.Millisecond
	t.Cleanup(func() { expiringRepeat = old })
	now := time.Now()
	p := mustPair(t, pairOpts{mod: func(g *grant.Grant) { g.NBF, g.EXP = now.Add(-6*time.Second).Unix(), now.Add(8*time.Second).Unix() }})
	n := 0
	deadline := time.After(6 * time.Second)
	for n < 3 {
		select {
		case e := <-p.cli.Events():
			if e.Type == EventExpiring {
				n++
			}
		case <-deadline:
			t.Fatalf("got %d expiring notices, want 3", n)
		}
	}
}
