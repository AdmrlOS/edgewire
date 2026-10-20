package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/client"
	"github.com/AdmrlOS/edgewire/internal/forward"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/server"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

func echo(t *testing.T) forward.Targets {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return forward.Targets{"web": {ID: "web", Kind: forward.KindTCP, Address: ln.Addr().String()}}
}

func TestDialOverICE(t *testing.T) {
	env := testkit.NewEnv([]string{"web"}, nil)
	cs, ds := signal.NewMemPair()
	answer := make(chan signal.ICEInfo, 1)
	devc := make(chan error, 1)
	go func() {
		s, err := server.Accept(context.Background(), env.Signed, ds, echo(t), server.Options{Trust: env.Trust, Key: env.DeviceKey, DeviceID: testkit.Dev,
			IncludeLoopback: true, Answer: func(r signal.OpenReply) error { answer <- r.ICE; return nil }})
		if s != nil {
			t.Cleanup(func() { s.Close(0, "") })
		}
		devc <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s, err := client.Dial(ctx, env.Signed, <-answer, cs, client.Options{Key: env.ClientKey, Trust: env.Trust, Device: testkit.Dev, Org: testkit.Org, IncludeLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(0, "")
	if err := <-devc; err != nil {
		t.Fatal(err)
	}
	if s.Path().Kind != path.Direct {
		t.Fatal(s.Path())
	}
	c, err := s.OpenStream(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("hi"))
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hi" {
		t.Fatalf("%q %v", b, err)
	}
	// ICE gets torn down with the session
	s.Close(0, "")
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("not done")
	}
}

func TestDialRejectsBadInputs(t *testing.T) {
	env := testkit.NewEnv([]string{"web"}, nil)
	ctx := context.Background()
	dial := func(sg grant.SignedGrant, o client.Options) error {
		cs, _ := signal.NewMemPair()
		_, err := client.Dial(ctx, sg, client.DeviceICE{}, cs, o)
		return err
	}
	if err := dial(env.Signed, client.Options{Trust: env.Trust, Device: testkit.Dev, Org: testkit.Org}); err == nil {
		t.Fatal("no key accepted")
	}
	other, _ := identity.Generate()
	if err := dial(env.Signed, client.Options{Key: other, Trust: env.Trust, Device: testkit.Dev, Org: testkit.Org}); err == nil {
		t.Fatal("wrong key accepted")
	}
	bad := env.Signed
	bad.SigMLDSA = nil
	if err := dial(bad, client.Options{Key: env.ClientKey, Trust: env.Trust, Device: testkit.Dev, Org: testkit.Org}); !errors.Is(err, grant.ErrInvalid) {
		t.Fatalf("bad sig: %v", err)
	}
	exp := testkit.NewEnv([]string{"web"}, func(g *grant.Grant) {
		g.NBF, g.EXP = time.Now().Add(-time.Hour).Unix(), time.Now().Add(-time.Minute).Unix()
	})
	if err := dial(exp.Signed, client.Options{Key: exp.ClientKey, Trust: exp.Trust, Device: testkit.Dev, Org: testkit.Org}); !errors.Is(err, grant.ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	// The trust store's clock decides validity.
	exp.Trust.Now = func() time.Time { return time.Unix(exp.Grant.NBF+1, 0) }
	if err := dial(exp.Signed, client.Options{Key: exp.ClientKey, Trust: exp.Trust, Device: testkit.Dev, Org: testkit.Org}); errors.Is(err, grant.ErrExpired) {
		t.Fatal("trust clock ignored")
	}
}

// Trust is mandatory, and the grant must be for the device and organisation
// the caller asked for (spec/grant.md section 3 rule 8).
func TestDialTrustDeviceOrgChecks(t *testing.T) {
	env := testkit.NewEnv([]string{"web"}, nil)
	dial := func(o client.Options) error {
		cs, _ := signal.NewMemPair()
		o.Key = env.ClientKey
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		_, err := client.Dial(ctx, env.Signed, client.DeviceICE{}, cs, o)
		return err
	}
	err := dial(client.Options{})
	if err == nil || !strings.Contains(err.Error(), "Trust is required") {
		t.Fatalf("nil Trust: %v", err)
	}
	// An unrelated issuer must not verify.
	foreign := testkit.NewEnv([]string{"web"}, nil)
	if err := dial(client.Options{Trust: foreign.Trust, Device: testkit.Dev, Org: testkit.Org}); !errors.Is(err, grant.ErrUnknown) {
		t.Fatalf("foreign issuer: %v", err)
	}
	other := "33333333-3333-4333-8333-333333333333"
	for name, o := range map[string]client.Options{
		"wrong device": {Trust: env.Trust, Device: other, Org: testkit.Org},
		"wrong org":    {Trust: env.Trust, Device: testkit.Dev, Org: other},
		"no device":    {Trust: env.Trust, Org: testkit.Org},
		"no org":       {Trust: env.Trust, Device: testkit.Dev},
	} {
		if err := dial(o); !errors.Is(err, grant.ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Matching expectations pass the grant checks (the dial then fails on
	// the missing device, not on the grant).
	err = dial(client.Options{Trust: env.Trust, Device: testkit.Dev, Org: testkit.Org})
	if errors.Is(err, grant.ErrInvalid) || errors.Is(err, grant.ErrUnknown) || (err != nil && strings.Contains(err.Error(), "Trust")) {
		t.Fatalf("matching expectations rejected: %v", err)
	}
}

func TestTrustFileFormat(t *testing.T) {
	env := testkit.NewEnv([]string{"web"}, nil)
	ts, err := grant.ParseTrustJSON(env.TrustJSON())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Verify(env.Signed); err != nil {
		t.Fatalf("grant does not verify under the parsed trust file: %v", err)
	}
	for name, in := range map[string]string{
		"empty list": `[]`, "not json": `{`, "bad kid": `[{"kid":"deadbeefdeadbeef","scope":"standard","ed25519":"","mldsa65":""}]`,
	} {
		if _, err := grant.ParseTrustJSON([]byte(in)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	var es []grant.TrustEntry
	json.Unmarshal(env.TrustJSON(), &es)
	es[0].Scope = "root"
	b, _ := json.Marshal(es)
	if _, err := grant.ParseTrustJSON(b); err == nil {
		t.Error("bad scope accepted")
	}
	es[0].Scope, es[0].KID = grant.ScopeStandard, "0000000000000000"
	b, _ = json.Marshal(es)
	if _, err := grant.ParseTrustJSON(b); err == nil {
		t.Error("kid not matching the key accepted")
	}
}

func TestErrNoPathMessage(t *testing.T) {
	if (&client.ErrNoPath{RelayNotEntitled: true}).Error() == (&client.ErrNoPath{}).Error() {
		t.Fatal("hint missing")
	}
}

func TestDialContextCancelled(t *testing.T) {
	env := testkit.NewEnv([]string{"web"}, nil)
	cs, _ := signal.NewMemPair()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	// No device answers; ICE cannot connect, ctx expiry must be returned promptly.
	_, err := client.Dial(ctx, env.Signed, client.DeviceICE{Ufrag: "abcd", Pwd: "0123456789012345678901"}, cs, client.Options{Key: env.ClientKey, Trust: env.Trust, Device: testkit.Dev, Org: testkit.Org, IncludeLoopback: true})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
}
