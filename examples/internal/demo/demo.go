// Package demo wires a client and a device together inside one process so the
// examples run without a backend, NATS or a second machine. In production the
// grant comes from the backend and the signaler is NATS.
package demo

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/AdmrlOS/edgewire/backend"
	"github.com/AdmrlOS/edgewire/client"
	"github.com/AdmrlOS/edgewire/forward"
	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
	"github.com/AdmrlOS/edgewire/server"
	"github.com/AdmrlOS/edgewire/session"
	"github.com/AdmrlOS/edgewire/signal"
)

// Start returns connected client and device sessions. targets nil means the
// caller serves AcceptStream/AcceptFlow on the device session itself; ids
// lists the target ids the grant allows.
func Start(ctx context.Context, ids []string, targets forward.Targets) (session.Session, session.Session, error) {
	issuerKey, err := identity.Generate()
	if err != nil {
		return nil, nil, err
	}
	clientKey, err := identity.Generate()
	if err != nil {
		return nil, nil, err
	}
	deviceKey, err := identity.Generate()
	if err != nil {
		return nil, nil, err
	}
	iss := grant.NewIssuer(issuerKey)
	trust := grant.NewTrustStore()
	if err = trust.Add(iss.KID, grant.ScopeStandard, issuerKey.Public()); err != nil {
		return nil, nil, err
	}
	sg, _, err := backend.MintGrant(iss, backend.MintParams{
		Application: grant.ApplicationWorkloadForward,
		Org:         "11111111-1111-4111-8111-111111111111", Dev: "22222222-2222-4222-8222-222222222222",
		Principal: "user:demo", ClientPub: clientKey.Public(), DevicePub: deviceKey.Public(), Targets: ids,
	})
	if err != nil {
		return nil, nil, err
	}
	cs, ds := signal.NewMemPair()
	answer := make(chan signal.ICEInfo, 1)
	var wg sync.WaitGroup
	var dev session.Session
	var devErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		dev, devErr = server.Accept(ctx, sg, ds, targets, server.Options{
			Trust: trust, Key: deviceKey, IncludeLoopback: true,
			Answer: func(i signal.ICEInfo) error { answer <- i; return nil },
		})
		if devErr != nil {
			close(answer)
		}
	}()
	info, ok := <-answer
	if !ok { // the device rejected before answering
		wg.Wait()
		return nil, nil, fmt.Errorf("demo: device rejected the open: %w", devErr)
	}
	c, cerr := client.Dial(ctx, sg, info, cs, client.Options{Key: clientKey, Trust: trust, IncludeLoopback: true})
	wg.Wait()
	if devErr != nil || cerr != nil {
		if c != nil {
			_ = c.Close(session.OK, "")
		}
		if dev != nil {
			_ = dev.Close(session.OK, "")
		}
		return nil, nil, errors.Join(devErr, cerr)
	}
	return c, dev, nil
}
