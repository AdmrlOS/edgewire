package client_test

import (
	"context"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/client"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/server"
	"github.com/AdmrlOS/edgewire/internal/session"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/AdmrlOS/edgewire/internal/testkit"
)

func TestSetupStateTimings(t *testing.T) {
	env := testkit.NewEnv([]string{"web"}, nil)
	cs, ds := signal.NewMemPair()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	answer := make(chan signal.ICEInfo, 1)
	done := make(chan session.Session, 1)
	prepared := path.PrepareCandidates(ctx, path.ICEConfig{IncludeLoopback: true})
	defer prepared.Close()
	states := make(chan session.State, 16)
	go func() {
		s, _ := server.Accept(ctx, env.Signed, ds, nil, server.Options{Trust: env.Trust, Key: env.DeviceKey, DeviceID: testkit.Dev, IncludeLoopback: true, Services: func(string) (string, bool) { return session.ProtoTCP, true }, Answer: func(r signal.OpenReply) error { answer <- r.ICE; return nil }})
		done <- s
	}()
	s, err := client.Dial(ctx, env.Signed, <-answer, cs, client.Options{Prepared: prepared, Trust: env.Trust, Key: env.ClientKey, Device: testkit.Dev, Org: testkit.Org, IncludeLoopback: true, OnState: func(st session.State) { states <- st }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(0, "")
	dev := <-done
	if dev == nil {
		t.Fatal("device failed")
	}
	defer dev.Close(0, "")
	var got []session.State
	for len(states) > 0 {
		got = append(got, <-states)
	}
	want := []session.State{session.StateOpening, session.StateICE, session.StateHandshake, session.StateAuth, session.StateEstablished}
	if len(got) != len(want) {
		t.Fatalf("states %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("states %v", got)
		}
	}
}
