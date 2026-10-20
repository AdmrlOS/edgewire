package forward

import (
	"context"
	"net"
	"testing"
)

func TestTargetUsesSuppliedDialer(t *testing.T) {
	called := 0
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	tg := Target{ID: "udp", Kind: KindUDP, Address: "must-not-dial-host", Dial: func(ctx context.Context) (net.Conn, error) { called++; return a, nil }}
	up, err := tg.connect(context.Background())
	if err != nil || up != a || called != 1 {
		t.Fatalf("%v %v calls=%d", up, err, called)
	}
}
