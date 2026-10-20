package path_test

import (
	"context"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

func TestWatchInterfacesReportsAddressChange(t *testing.T) {
	e := testkit.NewNetChange(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := path.WatchInterfaces(ctx, e.Cli, nil, 20*time.Millisecond)
	select {
	case <-ch:
		t.Fatal("event without a change")
	case <-time.After(150 * time.Millisecond):
	}
	e.Move()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no event after the client moved")
	}
}

// BenchmarkWatchPoll is the cost of one poll on the real host: the work
// WatchInterfaces does every WatchInterval (250 ms).
func BenchmarkWatchPoll(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_ = path.AddrSignature(nil, nil)
	}
}
