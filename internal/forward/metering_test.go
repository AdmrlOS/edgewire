package forward

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/session"
)

func TestServicePayloadMetering(t *testing.T) {
	for _, mode := range []string{"tcp", "messages"} {
		t.Run(mode, func(t *testing.T) {
			target := Target{ID: "svc", Kind: KindTCP, Address: echoTCP(t)}
			if mode == "messages" {
				target.Kind = KindUDP
				target.Address = echoUDP(t)
			}
			cli, dev := sessions(t, []string{"svc"}, Targets{"svc": target})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			payload := []byte("payload without framing")
			if mode == "tcp" {
				s, err := cli.OpenStream(ctx, "svc")
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				if _, err := s.Write(payload); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(s, make([]byte, len(payload))); err != nil {
					t.Fatal(err)
				}
			} else {
				s, err := session.OpenMessageStream(ctx, cli, "svc")
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				if err := s.SendMessage(payload); err != nil {
					t.Fatal(err)
				}
				p, err := s.RecvMessage()
				if err != nil || string(p) != string(payload) {
					t.Fatal(string(p), err)
				}
			}
			deadline := time.Now().Add(time.Second)
			for dev.Stats().AppTx != uint64(len(payload)) && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			st := dev.Stats()
			if st.AppTx != uint64(len(payload)) || st.AppRx != uint64(len(payload)) {
				t.Fatalf("tx=%d rx=%d want %d", st.AppTx, st.AppRx, len(payload))
			}
		})
	}
}
