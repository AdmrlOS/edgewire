package session

import (
	"github.com/AdmrlOS/edgewire/internal/path"
	"net"
	"sync"
	"time"
)

// evalDelay models propagation independently of CPU scheduling (synctest).
// Unlike vnet jitter it never sleeps holding the router's global mutex.
type evalDelay struct {
	path.PathConn
	queue chan evalPacket
	stop  chan struct{}
	once  sync.Once
}

func newEvalDelay(p path.PathConn) *evalDelay {
	d := &evalDelay{PathConn: p, queue: make(chan evalPacket, 4096), stop: make(chan struct{})}
	go func() {
		for {
			select {
			case <-d.stop:
				return
			case p := <-d.queue:
				if wait := time.Until(p.due); wait > 0 {
					timer := time.NewTimer(wait)
					select {
					case <-timer.C:
					case <-d.stop:
						timer.Stop()
						return
					}
				}
				_, _ = d.PathConn.WriteTo(p.b, p.addr)
			}
		}
	}()
	return d
}
func (d *evalDelay) WriteTo(b []byte, a net.Addr) (int, error) {
	p := evalPacket{b: append([]byte(nil), b...), addr: a, due: time.Now().Add(20 * time.Millisecond)}
	select {
	case d.queue <- p:
		return len(b), nil
	case <-d.stop:
		return 0, net.ErrClosed
	}
}
func (d *evalDelay) Close() error { d.once.Do(func() { close(d.stop) }); return d.PathConn.Close() }
