package path

import (
	"context"
	"crypto/tls"
	"io"
	"testing"
	"time"

	"github.com/AdmrlOS/quic-go"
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
