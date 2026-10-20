package forward

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/session"
	"github.com/pion/logging"
	"github.com/pion/transport/v5/vnet"
)

// The service socket exists only in a caller-owned virtual container network.
// The target's host address is deliberately undialable: no fallback can pass.
func TestLossyContainerDialerEchoAndMetering(t *testing.T) {
	for _, tr := range []string{"unprotected", "protected"} {
		t.Run(tr, func(t *testing.T) {
			router, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: "192.0.2.0/24", LoggerFactory: logging.NewDefaultLoggerFactory()})
			if err != nil {
				t.Fatal(err)
			}
			containerNet, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{"192.0.2.2"}})
			if err != nil {
				t.Fatal(err)
			}
			if err = router.AddNet(containerNet); err != nil {
				t.Fatal(err)
			}
			if err = router.Start(); err != nil {
				t.Fatal(err)
			}
			defer router.Stop()
			service, err := containerNet.ListenPacket("udp4", "192.0.2.2:9000")
			if err != nil {
				t.Fatal(err)
			}
			defer service.Close()
			go func() {
				b := make([]byte, 2048)
				for {
					n, a, err := service.ReadFrom(b)
					if err != nil {
						return
					}
					_, _ = service.WriteTo(b[:n], a)
				}
			}()
			var calls atomic.Int32
			ts := Targets{"udp": {ID: "udp", Kind: KindUDP, Address: "must-not-dial-host", Dial: func(context.Context) (net.Conn, error) {
				calls.Add(1)
				return containerNet.Dial("udp4", "192.0.2.2:9000")
			}}}
			cli, dev := sessions(t, []string{"udp"}, ts)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			f, err := cli.OpenFlow(ctx, "udp", session.WithLossy(func() uint32 {
				if tr == "unprotected" {
					return 1000000
				}
				return 1000
			}(), 40*time.Millisecond, 500000))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err = f.Send([]byte("container-only")); err != nil {
				t.Fatal(err)
			}
			b, err := f.Recv(ctx)
			if err != nil || string(b) != "container-only" {
				t.Fatalf("echo %q: %v", b, err)
			}
			time.Sleep(180 * time.Millisecond)
			s := dev.Stats()
			if calls.Load() != 1 || s.AppTx != 14 || s.AppRx != 14 {
				t.Fatalf("dial calls=%d tx=%d rx=%d", calls.Load(), s.AppTx, s.AppRx)
			}
		})
	}
}
