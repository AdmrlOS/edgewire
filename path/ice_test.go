package path

import (
	"context"
	"crypto/tls"
	"github.com/AdmrlOS/edgewire/signal"
	"io"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// TestICERestartKeepsQUIC answers RFC 7.1: does the ice.Conn (and so the
// QUIC connection above it) survive Agent.Restart?
func TestICERestartKeepsQUIC(t *testing.T) {
	cli, dev := icePair(t)
	qc := &quic.Config{MaxIdleTimeout: 30 * time.Second, KeepAlivePeriod: time.Second}
	srvTr := &quic.Transport{Conn: dev}
	ln, err := srvTr.Listen(&tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, NextProtos: []string{"t"}}, qc)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		for {
			s, err := c.AcceptStream(context.Background())
			if err != nil {
				return
			}
			go io.Copy(s, s)
		}
	}()
	cliTr := &quic.Transport{Conn: cli}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	conn, err := cliTr.Dial(ctx, VirtualRemote(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"t"}}, qc)
	if err != nil {
		t.Fatal(err)
	}
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	echo := func(msg string) {
		t.Helper()
		if _, err := s.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, len(msg))
		if _, err := io.ReadFull(s, b); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := cli.Local()
	echo("before")
	if err := cli.Restart(); err != nil {
		t.Fatal(err)
	}
	// The stream and connection must still work after the restart completes.
	deadline := time.Now().Add(30 * time.Second)
	for {
		s.SetDeadline(time.Now().Add(3 * time.Second))
		_, werr := s.Write([]byte("after"))
		b := make([]byte, 5)
		_, rerr := io.ReadFull(s, b)
		if werr == nil && rerr == nil {
			break
		}
		if conn.Context().Err() != nil {
			t.Fatalf("QUIC connection died across ICE restart: %v", context.Cause(conn.Context()))
		}
		if time.Now().After(deadline) {
			t.Fatalf("no echo after restart: %v %v", werr, rerr)
		}
	}
	if conn.Context().Err() != nil {
		t.Fatal("connection closed")
	}
	after, _ := cli.Local()
	if after.Ufrag == before.Ufrag || after.Pwd == before.Pwd {
		t.Fatal("restart did not change local credentials")
	}
	t.Logf("ice.Conn and QUIC survived Agent.Restart (gen=%d)", cli.gen.Load())
}

// TestICEFailedHandsOverToOnFailed covers the real Failed transition (as
// opposed to a closed agent): the peer's agent goes silent, the local one
// passes Disconnected to Failed and must call OnFailed instead of
// restarting.
func TestICEFailedHandsOverToOnFailed(t *testing.T) {
	cs, ds := signal.NewMemPair()
	dev, err := NewICE(ICEConfig{IncludeLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	failed := make(chan string, 4)
	cli, err := NewICE(ICEConfig{IncludeLoopback: true, Controlling: true, AutoRestart: true,
		DisconnectedTimeout: 500 * time.Millisecond, FailedTimeout: time.Second,
		OnFailed: func(r string) { failed <- r }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close(); dev.Close() })
	ctx := context.Background()
	dev.WaitGathered(ctx, GatherWait)
	if err := dev.Start(ctx, ds, nil); err != nil {
		t.Fatal(err)
	}
	info, _ := dev.Local()
	if err := cli.Start(ctx, cs, &info); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*ICEPath{cli, dev} {
		if err := p.Wait(ctx, 10*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	gen := cli.gen.Load()
	// Silence the peer without telling the client: its agent closes, so
	// consent checks go unanswered.
	dev.StopICE()
	select {
	case r := <-failed:
		t.Logf("OnFailed(%q) after the peer went silent", r)
	case <-time.After(15 * time.Second):
		t.Fatal("OnFailed never called")
	}
	if cli.gen.Load() != gen {
		t.Fatal("AutoRestart ran although OnFailed owns recovery")
	}
}
