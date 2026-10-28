package session

import (
	"github.com/AdmrlOS/edgewire/internal/path"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type evalPacket struct {
	b      []byte
	addr   net.Addr
	due    time.Time
	queued time.Time
}

// 5 Mbit/s FIFO, bounded to 200 ms, outside QUIC and before vnet propagation.
type evalBottleneck struct {
	path.PathConn
	mu      sync.Mutex
	next    time.Time
	queue   chan evalPacket
	stop    chan struct{}
	once    sync.Once
	drops   atomic.Int64
	maxWait atomic.Int64
}

func newEvalBottleneck(p path.PathConn) *evalBottleneck {
	b := &evalBottleneck{PathConn: p, queue: make(chan evalPacket, 1024), stop: make(chan struct{})}
	go func() {
		for {
			select {
			case <-b.stop:
				return
			case pkt := <-b.queue:
				// A stalled virtual link catches up to its serialization clock;
				// an already-due packet must not incur another timer/scheduler hop.
				if wait := time.Until(pkt.due); wait > 0 {
					timer := time.NewTimer(wait)
					select {
					case <-b.stop:
						timer.Stop()
						return
					case <-timer.C:
					}
				}
				wait := time.Since(pkt.queued).Nanoseconds()
				for {
					old := b.maxWait.Load()
					if wait <= old || b.maxWait.CompareAndSwap(old, wait) {
						break
					}
				}
				_, _ = b.PathConn.WriteTo(pkt.b, pkt.addr)
			}
		}
	}()
	return b
}
func (b *evalBottleneck) WriteTo(p []byte, a net.Addr) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	due := b.next
	if due.Before(now) {
		due = now
	}
	due = due.Add(time.Duration(len(p)) * time.Second / 625000)
	if due.Sub(now) > 200*time.Millisecond {
		b.drops.Add(1)
		return len(p), nil
	}
	pkt := evalPacket{append([]byte(nil), p...), a, due, now}
	select {
	case <-b.stop:
		return 0, net.ErrClosed
	case b.queue <- pkt:
		b.next = due
		return len(p), nil
	default:
		b.drops.Add(1)
		return len(p), nil
	}
}
func (b *evalBottleneck) Close() error {
	b.once.Do(func() { close(b.stop) })
	return b.PathConn.Close()
}

func evalBulk(p *pair, ctxDone <-chan struct{}) *atomic.Int64 {
	n := new(atomic.Int64)
	go func() {
		s, _, err := p.dev.AcceptStream(p.cli.q.Context())
		if err != nil {
			return
		}
		defer s.Close()
		buf := make([]byte, 65536)
		for {
			k, e := s.Read(buf)
			n.Add(int64(k))
			if e != nil {
				return
			}
		}
	}()
	go func() {
		s, err := p.cli.OpenStream(p.cli.q.Context(), "echo")
		if err != nil {
			return
		}
		defer s.Close()
		go func() { <-ctxDone; _ = s.SetWriteDeadline(time.Now()); s.Close() }()
		_, _ = io.Copy(s, evalZeros{})
	}()
	return n
}

type evalZeros struct{}

func (evalZeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
