package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestDeadlineOverloadWaitsUntilExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Conn{done: make(chan struct{})}
		f := &flow{c: c, done: make(chan struct{})}
		d := &deadlineFlow{f: f, open: FlowOpen{DlMs: 10, DlTr: "stream"}, queue: make(chan deadlineMessage, 1)}
		d.queue <- deadlineMessage{}
		start := time.Now()
		if err := d.send([]byte("overflow")); err != nil {
			t.Fatal(err)
		}
		if time.Since(start) != 10*time.Millisecond {
			t.Fatalf("overload returned at %v instead of D", time.Since(start))
		}
		if c.dlExpired.Load() != 1 {
			t.Fatal("expired not counted")
		}
	})
}

func TestDeadlineExpiryCancelsQueuedRetry(t *testing.T) {
	p := mustPair(t, pairOpts{})
	q := &p.cli.dlQueue
	q.once.Do(func() { q.wake = make(chan struct{}, 1) })
	f := p.cli.newFlow(1, "udp", Normal)
	defer f.shut()
	d := newDeadlineFlow(f, FlowOpen{DlMs: 10, DlTr: "datagram", DlWin: 256})
	until := time.Now().Add(time.Millisecond * 10)
	d.datagram(deadlineMessage{body: []byte("expire"), until: until})
	packet := q.packets[0]
	d.tick(until)
	select {
	case <-packet.done:
	default:
		t.Fatal("expiry left queued retry live")
	}
}
