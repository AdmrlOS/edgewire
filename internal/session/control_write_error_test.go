package session

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Force a real QUIC control frame to stop after zero bytes, a header prefix,
// or a body prefix. Waiting writers and a reentrant OnClose must not reuse it.
func TestControlWriteErrorPoisonsFramedStream(t *testing.T) {
	for _, prefix := range []int{0, 1, 8} {
		t.Run(map[int]string{0: "zero", 1: "header", 8: "body"}[prefix], func(t *testing.T) {
			var c *Conn
			callback := make(chan error, 1)
			var closes atomic.Int32
			p := mustPair(t, pairOpts{cliMod: func(cfg *Config) {
				cfg.OnClose = append(cfg.OnClose, func() { closes.Add(1); callback <- c.writeCtrl(Msg{T: MsgPong, Seq: 999}) })
			}})
			c = p.cli
			s := c.sched
			bulk := &schedEntry{w: 4, bulk: true, credit: 2048, inWrite: 1, reg: true, last: time.Now()}
			s.mu.Lock()
			s.set = map[*schedEntry]struct{}{bulk: {}, &c.ctrlEnt: {}}
			c.ctrlEnt.reg = true
			c.ctrlEnt.credit = prefix
			s.slow.Store(true)
			s.mu.Unlock()
			before := s.bytes[Critical].Load()
			result := make(chan error, 1)
			go func() {
				result <- c.writeCtrlWithin(Msg{T: MsgHello, Hello: &Hello{LibVersion: strings.Repeat("x", 256)}}, 50*time.Millisecond)
			}()
			// The artificial contender keeps any unsent suffix blocked until timeout.
			if prefix > 0 {
				until := time.Now().Add(time.Second)
				for s.bytes[Critical].Load()-before < uint64(prefix) {
					if time.Now().After(until) {
						t.Fatal("fixture did not send prefix")
					}
					time.Sleep(time.Millisecond)
				}
			}
			waiting := make(chan error, 8)
			for range 8 {
				go func() { waiting <- c.writeCtrlWithin(Msg{T: MsgPong, Seq: 1234}, time.Second) }()
			}
			select {
			case err := <-result:
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("write error=%v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("failed writer deadlocked")
			}
			// Unblock the scheduler: a poisoned frame must still prevent new writes.
			s.mu.Lock()
			bulk.inWrite = 0
			delete(s.set, bulk)
			s.broadcast()
			s.mu.Unlock()
			for range 8 {
				select {
				case err := <-waiting:
					if err == nil {
						t.Error("waiting writer reused damaged stream")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("waiting writer deadlocked")
				}
			}
			select {
			case err := <-callback:
				if err == nil {
					t.Error("OnClose reused stream")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("OnClose control write deadlocked")
			}
			if got := s.bytes[Critical].Load() - before; got != uint64(prefix) {
				t.Fatalf("sent %d frame bytes, want prefix only %d", got, prefix)
			}
			terminal := c.TerminalError()
			if terminal == nil || terminal.Code != Internal || !strings.Contains(terminal.Reason, "i/o timeout") {
				t.Fatalf("underlying local reason lost: %+v", terminal)
			}
			if closes.Load() != 1 {
				t.Fatalf("OnClose calls=%d", closes.Load())
			}
			select {
			case <-p.dev.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("peer not closed")
			}
			if e := p.dev.TerminalError(); e == nil || e.Code != Internal || e.Reason != reasonFor(Internal) {
				t.Fatalf("unsanitized peer close: %+v", e)
			}
		})
	}
}

func TestControlSuccessfulFramesRemainReusable(t *testing.T) {
	p := mustPair(t, pairOpts{})
	for i := range 3 {
		if err := p.cli.writeCtrl(Msg{T: MsgPong, Seq: uint64(i)}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := p.cli.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if p.cli.TerminalError() != nil {
		t.Fatal("successful writes poisoned stream")
	}
}
