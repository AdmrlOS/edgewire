package server_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/client"
	"github.com/AdmrlOS/edgewire/forward"
	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/server"
	"github.com/AdmrlOS/edgewire/session"
	"github.com/AdmrlOS/edgewire/signal"
)

func TestCodeFor(t *testing.T) {
	cases := map[error]session.ErrorCode{
		grant.ErrExpired:   session.GrantExpired,
		grant.ErrInvalid:   session.GrantInvalid,
		grant.ErrUnknown:   session.GrantInvalid,
		errors.New("boom"): session.Internal,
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
	_, err := server.Accept(context.Background(), env.Signed, ds, nil, server.Options{Trust: env.Trust, Key: env.DeviceKey,
		IncludeLoopback: true, Answer: func(signal.ICEInfo) error { return want }})
	if !errors.Is(err, want) {
		t.Fatalf("%v", err)
	}
}

func TestInvalidTargetTableRefused(t *testing.T) {
	env := testkit.NewEnv([]string{"lan"}, nil)
	_, ds := signal.NewMemPair()
	ts := forward.Targets{"lan": {ID: "lan", Kind: forward.KindTCP, Address: "10.1.1.1:22"}} // no allow_lan
	_, err := server.Accept(context.Background(), env.Signed, ds, ts, server.Options{Trust: env.Trust, Key: env.DeviceKey,
		Answer: func(signal.ICEInfo) error { t.Fatal("answered"); return nil }})
	if err == nil {
		t.Fatal("invalid table accepted")
	}
}

func TestAcceptTimesOutWithoutClient(t *testing.T) {
	env := testkit.NewEnv([]string{"web"}, nil)
	_, ds := signal.NewMemPair()
	start := time.Now()
	_, err := server.Accept(context.Background(), env.Signed, ds, nil, server.Options{Trust: env.Trust, Key: env.DeviceKey,
		IncludeLoopback: true, AcceptTimeout: 500 * time.Millisecond, Answer: func(signal.ICEInfo) error { return nil }})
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
		s, _ := server.Accept(context.Background(), env.Signed, ds, nil, server.Options{Trust: env.Trust, Key: env.DeviceKey,
			IncludeLoopback: true, Answer: func(i signal.ICEInfo) error { answer <- i; return nil }})
		devc <- s
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cli, err := client.Dial(ctx, env.Signed, <-answer, cs, client.Options{Key: env.ClientKey, Trust: env.Trust, IncludeLoopback: true})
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
