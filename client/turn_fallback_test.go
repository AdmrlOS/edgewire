package client_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/client"
	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/server"
	"github.com/AdmrlOS/edgewire/signal"
	"github.com/pion/turn/v5"
)

type relayOnlySignal struct{ signal.Signaler }

func (s relayOnlySignal) Send(ctx context.Context, f signal.Frame) error {
	if f.T == signal.TCand && !strings.Contains(f.Cand, " typ relay") {
		return nil
	}
	return s.Signaler.Send(ctx, f)
}

// A real TURN server that refuses permissions models coturn's private-peer
// ACL, as encountered by a backend pod connecting to a private lab device.
func TestDialFallsBackAfterTURNPermissionDenied(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ts, err := turn.NewServer(turn.ServerConfig{
		Realm: "test", AuthHandler: func(ra *turn.RequestAttributes) (string, []byte, bool) {
			return ra.Username, turn.GenerateAuthKey(ra.Username, ra.Realm, "password"), true
		},
		PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: pc,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{RelayAddress: net.ParseIP("127.0.0.1"), Address: "127.0.0.1"},
			PermissionHandler:     func(net.Addr, net.IP) bool { return false },
		}},
	})
	if err != nil {
		pc.Close()
		t.Fatal(err)
	}
	defer ts.Close()
	env := testkit.NewEnv([]string{"web"}, func(g *grant.Grant) {
		g.Paths = grant.Paths{Relay: true, NATS: true}
		g.ICEServers = []grant.ICEServer{{URLs: []string{fmt.Sprintf("turn:%s?transport=udp", pc.LocalAddr())}, Username: "user", Credential: "password"}}
	})
	csRaw, ds := signal.NewMemPair()
	cs := relayOnlySignal{csRaw}
	dsFiltered := relayOnlySignal{ds}
	answer := make(chan signal.ICEInfo, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	devc := make(chan error, 1)
	go func() {
		s, err := server.Accept(ctx, env.Signed, dsFiltered, echo(t), server.Options{Trust: env.Trust, Key: env.DeviceKey, IncludeLoopback: true,
			Interfaces: func(name string) bool { return name == "lo0" || name == "lo" },
			Answer:     func(i signal.ICEInfo) error { i.Candidates = nil; answer <- i; return nil },
		})
		if s != nil {
			defer s.Close(0, "")
			<-ctx.Done()
		}
		devc <- err
	}()
	s, err := client.Dial(ctx, env.Signed, <-answer, cs, client.Options{Key: env.ClientKey, Trust: env.Trust, IncludeLoopback: true,
		Interfaces: func(name string) bool { return name == "lo0" || name == "lo" }, ICETimeout: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("TURN permission failure must not prevent packet fallback: %v", err)
	}
	defer s.Close(0, "")
	c, err := s.OpenStream(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("terminal-start")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len("terminal-start"))
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "terminal-start" {
		t.Fatalf("terminal data: %q, %v", b, err)
	}
}
