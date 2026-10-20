package path

import (
	"time"

	"github.com/pion/transport/v5"
)

func AddrSignature(n transport.Net, f func(string) bool) string {
	if f == nil {
		f = DefaultInterfaceFilter
	}
	return addrSignature(n, f)
}

// SetClock replaces the path's clock (before Start).
func SetClock(p *ICEPath, f func() time.Time) { p.now = f }

// LocalRestart runs the common trigger action (spec/paths.md section 6.2).
func LocalRestart(p *ICEPath, why string) { p.localRestart(why) }
