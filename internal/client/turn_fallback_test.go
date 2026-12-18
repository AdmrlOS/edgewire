package client_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/client"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/server"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/AdmrlOS/edgewire/internal/testkit"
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
// ACL, as seen when a client inside a restricted network connects to a device.
// Customer sessions have no packet relay over signalling (spec/paths.md
// section 1): the dial fails with NO_PATH instead of falling back.
func TestDialFailsWithoutFallbackAfterTURNPermissionDenied(t *testing.T) {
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
		g.Paths = grant.Paths{Relay: true}
		g.ICEServers = []grant.ICEServer{{URLs: []string{fmt.Sprintf("turn:%s?transport=udp", pc.LocalAddr())}, Username: "user", Credential: "password"}}
	})
	csRaw, ds := signal.NewMemPair()
	cs := relayOnlySignal{csRaw}
	dsFiltered := relayOnlySignal{ds}
	answer := make(chan signal.ICEInfo, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	go func() {
		s, _ := server.Accept(ctx, env.Signed, dsFiltered, echo(t), server.Options{Trust: env.Trust, Key: env.DeviceKey, DeviceID: testkit.Dev, IncludeLoopback: true,
			Interfaces: func(name string) bool { return name == "lo0" || name == "lo" },
			Answer:     func(r signal.OpenReply) error { i := r.ICE; i.Candidates = nil; answer <- i; return nil },
		})
		if s != nil {
			defer s.Close(0, "")
			<-ctx.Done()
		}
	}()
	_, err = client.Dial(ctx, env.Signed, <-answer, cs, client.Options{Key: env.ClientKey, Trust: env.Trust, Device: testkit.Dev, Org: testkit.Org, IncludeLoopback: true,
		Interfaces: func(name string) bool { return name == "lo0" || name == "lo" }, ICETimeout: 500 * time.Millisecond,
	})
	var np *client.ErrNoPath
	if !errors.As(err, &np) || np.RelayNotEntitled {
		t.Fatalf("want NO_PATH (relay entitled), got %v", err)
	}
}
