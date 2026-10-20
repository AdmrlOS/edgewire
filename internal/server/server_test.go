package server_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/client"
	"github.com/AdmrlOS/edgewire/internal/forward"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/server"
	"github.com/AdmrlOS/edgewire/internal/session"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/fxamacker/cbor/v2"
)

func TestCodeFor(t *testing.T) {
	cases := map[error]session.ErrorCode{
		grant.ErrExpired:                           session.GrantExpired,
		grant.ErrInvalid:                           session.GrantInvalid,
		grant.ErrUnknown:                           session.GrantInvalid,
		grant.ErrTargetDenied:                      session.TargetDenied,
		grant.ErrLimitExceeded:                     session.LimitExceeded,
		errors.New("boom"):                         session.Internal,
		&session.Error{Code: session.TargetDenied}: session.TargetDenied,
	}
	for err, want := range cases {
		if got := server.CodeFor(err); got != want {
			t.Errorf("%v: %v want %v", err, got, want)
		}
	}
}

func TestAcceptRequiresOptions(t *testing.T) {
	env := testkit.NewEnv([]string{"web"}, nil)
	_, ds := signal.NewMemPair()
	if _, err := server.Accept(context.Background(), env.Signed, ds, nil, server.Options{}); err == nil {
		t.Fatal("empty options accepted")
	}
}

func TestAnswerErrorAborts(t *testing.T) {
	env := testkit.NewEnv([]string{"web"}, nil)
	_, ds := signal.NewMemPair()
	want := errors.New("backend gone")
	_, err := server.Accept(context.Background(), env.Signed, ds, nil, server.Options{Trust: env.Trust, Key: env.DeviceKey, DeviceID: testkit.Dev,
		Services:        func(string) (string, bool) { return session.ProtoTCP, true },
		IncludeLoopback: true, Answer: func(signal.OpenReply) error { return want }})
	if !errors.Is(err, want) {
		t.Fatalf("%v", err)
	}
}

func TestInvalidTargetTableRefused(t *testing.T) {
	env := testkit.NewEnv([]string{"lan"}, nil)
	_, ds := signal.NewMemPair()
	ts := forward.Targets{"lan": {ID: "lan", Kind: forward.KindTCP, Address: "10.1.1.1:22"}} // no allow_lan
	_, err := server.Accept(context.Background(), env.Signed, ds, ts, server.Options{Trust: env.Trust, Key: env.DeviceKey, DeviceID: testkit.Dev,
		Answer: func(signal.OpenReply) error { t.Fatal("answered"); return nil }})
	if err == nil {
		t.Fatal("invalid table accepted")
	}
}

func TestAcceptTimesOutWithoutClient(t *testing.T) {
	env := testkit.NewEnv([]string{"web"}, nil)
	_, ds := signal.NewMemPair()
	start := time.Now()
	_, err := server.Accept(context.Background(), env.Signed, ds, nil, server.Options{Trust: env.Trust, Key: env.DeviceKey, DeviceID: testkit.Dev,
		Services:        func(string) (string, bool) { return session.ProtoTCP, true },
		IncludeLoopback: true, AcceptTimeout: 500 * time.Millisecond, Answer: func(signal.OpenReply) error { return nil }})
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

func TestEmbeddedModeServesGrantTargetsOnly(t *testing.T) {
	env := testkit.NewEnv([]string{"greeter"}, nil)
	cs, ds := signal.NewMemPair()
	answer := make(chan signal.ICEInfo, 1)
	devc := make(chan session.Session, 1)
	go func() {
		s, _ := server.Accept(context.Background(), env.Signed, ds, nil, server.Options{Trust: env.Trust, Key: env.DeviceKey, DeviceID: testkit.Dev,
			Services: func(n string) (string, bool) { return session.ProtoTCP, n == "greeter" || n == "other" }, IncludeLoopback: true, Answer: func(r signal.OpenReply) error { answer <- r.ICE; return nil }})
		devc <- s
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cli, err := client.Dial(ctx, env.Signed, <-answer, cs, client.Options{Key: env.ClientKey, Trust: env.Trust, Device: testkit.Dev, Org: testkit.Org, IncludeLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close(0, "")
	dev := <-devc
	defer dev.Close(0, "")
	go func() {
		c, target, err := dev.AcceptStream(ctx)
		if err == nil {
			c.Write([]byte(target))
			c.Close()
		}
	}()
	c, err := cli.OpenStream(ctx, "greeter")
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 7)
	if n, _ := c.Read(b); string(b[:n]) != "greeter" {
		t.Fatalf("%q", b[:n])
	}
	if _, err := cli.OpenStream(ctx, "other"); err == nil {
		t.Fatal("ungranted target opened in embedded mode")
	}
}

// spec/grant.md section 3 rule 9: the device checks grant.dev, its own key,
// and that every target is offered; nothing is answered before that.
func TestAcceptRule9(t *testing.T) {
	env := testkit.NewEnv([]string{"web", "other"}, nil)
	ts := forward.Targets{"web": {ID: "web", Kind: forward.KindTCP, Address: "127.0.0.1:1"}}
	other := "33333333-3333-4333-8333-333333333333"
	otherKey := testkit.NewEnv([]string{"web"}, nil).DeviceKey
	for name, c := range map[string]struct {
		opt  server.Options
		want session.ErrorCode
	}{
		"another device":     {server.Options{DeviceID: other, Key: env.DeviceKey}, session.GrantInvalid},
		"another device key": {server.Options{DeviceID: testkit.Dev, Key: otherKey}, session.GrantInvalid},
		"target not offered": {server.Options{DeviceID: testkit.Dev, Key: env.DeviceKey}, session.TargetDenied},
	} {
		_, ds := signal.NewMemPair()
		c.opt.Trust = env.Trust
		c.opt.Answer = func(signal.OpenReply) error { t.Errorf("%s: answered", name); return nil }
		_, err := server.Accept(context.Background(), env.Signed, ds, ts, c.opt)
		if got := server.CodeFor(err); err == nil || got != c.want {
			t.Errorf("%s: %v (%v), want %v", name, err, got, c.want)
		}
	}
}

// spec/wire.md section 10: the ew.open reply lists the offered services,
// restricted to the granted targets, with their protocols.
func TestAnswerListsGrantedServicesOnly(t *testing.T) {
	env := testkit.NewEnv([]string{"web", "telem"}, nil)
	_, ds := signal.NewMemPair()
	ts := forward.Targets{
		"web":    {ID: "web", Kind: forward.KindTCP, Address: "127.0.0.1:1"},
		"telem":  {ID: "telem", Kind: forward.KindUDP, Address: "127.0.0.1:2"},
		"secret": {ID: "secret", Kind: forward.KindTCP, Address: "127.0.0.1:3"}, // configured, not granted: never revealed
	}
	var got signal.OpenReply
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	_, _ = server.Accept(ctx, env.Signed, ds, ts, server.Options{Trust: env.Trust, Key: env.DeviceKey, DeviceID: testkit.Dev, IncludeLoopback: true,
		AcceptTimeout: 500 * time.Millisecond, Answer: func(r signal.OpenReply) error { got = r; return nil }})
	if !got.OK || got.Code != 0 {
		t.Fatalf("%+v", got)
	}
	want := []signal.Service{{Name: "telem", Protocol: "udp"}, {Name: "web", Protocol: "tcp"}}
	if len(got.Services) != 2 || got.Services[0] != want[0] || got.Services[1] != want[1] {
		t.Fatalf("services %+v, want %+v", got.Services, want)
	}
}

// spec/wire.md section 10: a replayed ew.open for a sid already opened is
// ignored until that grant's exp passes.
func TestReplayGuard(t *testing.T) {
	now := time.Unix(1000, 0)
	g := &server.ReplayGuard{Now: func() time.Time { return now }}
	if !g.First("ew_a", 1600) || g.First("ew_a", 1600) {
		t.Fatal("first/second")
	}
	if !g.First("ew_b", 1100) {
		t.Fatal("other sid")
	}
	now = time.Unix(1101, 0)
	if g.First("ew_a", 1600) {
		t.Fatal("replay before exp accepted")
	}
	if !g.First("ew_b", 1700) { // exp of the first ew_b passed
		t.Fatal("expired entry not forgotten")
	}
	now = time.Unix(1601, 0)
	if !g.First("ew_a", 2000) {
		t.Fatal("entry kept past exp")
	}
}

// spec/wire.md section 10: any grant version other than 3 is refused with
// UNSUPPORTED, before structural validation.
func TestAcceptRefusesOtherGrantVersionWithUnsupported(t *testing.T) {
	enc, err := cbor.Marshal(map[string]any{"v": 2, "sid": "ew_00000000000000000000"})
	if err != nil {
		t.Fatal(err)
	}
	cs, _ := signal.NewMemPair()
	env := testkit.NewEnv([]string{"web"}, nil)
	_, err = server.Accept(context.Background(), grant.SignedGrant{Grant: enc}, cs, forward.Targets{}, server.Options{
		Trust: env.Trust, Key: env.DeviceKey, DeviceID: testkit.Dev, Answer: func(signal.OpenReply) error { return nil },
	})
	var se *session.Error
	if !errors.As(err, &se) || se.Code != session.Unsupported {
		t.Fatalf("got %v, want UNSUPPORTED", err)
	}
}
