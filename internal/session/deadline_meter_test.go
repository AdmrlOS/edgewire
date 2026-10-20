package session

import (
	"github.com/AdmrlOS/edgewire/internal/accounting"
	"testing"
	"time"
)

func TestDeadlineMeterOnce(t *testing.T) {
	for _, tr := range []string{"stream", "datagram"} {
		t.Run(tr, func(t *testing.T) {
			pay := new(accounting.Counters)
			p := mustPair(t, pairOpts{devMod: func(c *Config) { c.Payload = pay }})
			ctx := ctx10(t)
			done := make(chan error, 1)
			go func() {
				r, err := p.dev.AcceptFlow(ctx)
				if err != nil {
					done <- err
					return
				}
				f, err := r.Accept()
				if err != nil {
					done <- err
					return
				}
				b, err := f.Recv(ctx)
				if err == nil {
					err = f.Send(b)
				}
				done <- err
			}()
			f, err := p.cli.OpenFlow(ctx, "udp", WithDeadline(150*time.Millisecond, tr, 4096))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			_ = f.Send([]byte("bytes"))
			if _, err := f.Recv(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			time.Sleep(180 * time.Millisecond)
			if pay.Total(true) != 5 || pay.Total(false) != 5 {
				t.Fatalf("tx=%d rx=%d", pay.Total(true), pay.Total(false))
			}
		})
	}
}
