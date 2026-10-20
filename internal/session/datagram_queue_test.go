package session

import (
	"testing"
	"time"
)

func TestKickUsesConnectionDatagramQueue(t *testing.T) {
	p := mustPair(t, pairOpts{})
	q := &p.cli.dlQueue
	q.once.Do(func() { q.wake = make(chan struct{}, 1) })
	p.cli.Kick()
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.packets) != 1 {
		t.Fatal("kick bypassed single connection sender")
	}
	if q.packets[0].until.IsZero() {
		t.Fatal("kick has no 25 ms expiry")
	}
}

func TestLossyUsesConnectionDatagramQueue(t *testing.T) {
	p := mustPair(t, pairOpts{})
	q := &p.cli.dlQueue
	q.once.Do(func() { q.wake = make(chan struct{}, 1) })
	f := p.cli.newFlow(1, "udp", Normal)
	defer f.shut()
	done := make(chan error, 1)
	go func() { done <- f.Send([]byte("queue")) }()
	limit := time.Now().Add(time.Second)
	for {
		q.mu.Lock()
		n := len(q.packets)
		q.mu.Unlock()
		if n > 0 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("Lossy bypassed queue: %v", err)
		default:
		}
		if time.Now().After(limit) {
			t.Fatal("not queued")
		}
		time.Sleep(time.Millisecond)
	}
	go p.cli.sendDeadlinePackets()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
