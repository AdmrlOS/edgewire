// Command ewproxy is the reference EdgeWire client: it forwards a local
// listener to a device target, or bridges stdin/stdout (ProxyCommand).
//
//	ewproxy forward -session s.json -key-dir ~/.ew -trust trust.json -nkey-seed seed.nk 127.0.0.1:8080 http
//	ewproxy stdio   -session s.json -key-dir ~/.ew -trust trust.json -nkey-seed seed.nk ssh
//
// trust.json lists the grant issuer keys the proxy accepts, as the backend
// serves them: a JSON array of {"kid", "scope", "ed25519", "mldsa65"} with
// both key halves in padded URL-safe base64. The proxy refuses any grant not
// signed by one of them. -device and -scope pin the grant to what you asked for.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/AdmrlOS/edgewire/backend"
	"github.com/AdmrlOS/edgewire/client"
	"github.com/AdmrlOS/edgewire/forward"
	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
	sig "github.com/AdmrlOS/edgewire/signal"
	"github.com/nats-io/nats.go"
)

func main() {
	ctx, stop := notifyCtx()
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ewproxy:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || (args[0] != "forward" && args[0] != "stdio") {
		return errors.New("usage: ewproxy forward|stdio [flags] [listen] target")
	}
	mode := args[0]
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	sessionFile := fs.String("session", "", "session response JSON from POST /cli/edgewire/session (required)")
	keyDir := fs.String("key-dir", "", "directory holding the client identity key (required)")
	trustFile := fs.String("trust", "", "issuer trust file: JSON [{kid, scope, ed25519, mldsa65}], padded base64url (required)")
	wantDev := fs.String("device", "", "device ID the grant must be for (recommended)")
	wantScope := fs.String("scope", "", "grant scope the session must have: standard or rescue")
	keyName := fs.String("key-name", "client.key", "identity key file name")
	seedFile := fs.String("nkey-seed", "", "file with the NATS user nkey seed (required)")
	natsURL := fs.String("nats", "", "NATS URL, overrides the session file")
	loopback := fs.Bool("loopback", false, "gather loopback ICE candidates (testing)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	rest := fs.Args()
	want := 1
	if mode == "forward" {
		want = 2
	}
	if len(rest) != want || *sessionFile == "" || *keyDir == "" || *trustFile == "" {
		return fmt.Errorf("usage: ewproxy %s -session f -key-dir d -trust f [-nkey-seed f] %s", mode, map[string]string{"forward": "<listen> <target>", "stdio": "<target>"}[mode])
	}

	trust, err := grant.LoadTrustFile(*trustFile)
	if err != nil {
		return err
	}
	var resp backend.SessionResponse
	b, err := os.ReadFile(*sessionFile) // #nosec G304 G703 -- operator-supplied path on their own machine
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &resp); err != nil {
		return fmt.Errorf("session file: %w", err)
	}
	g, err := resp.SignedGrant.Decode()
	if err != nil {
		return err
	}
	key, err := identity.Load(*keyDir, *keyName)
	if err != nil {
		return err
	}
	url := *natsURL
	if url == "" {
		url = strings.Join(resp.NATSURLs, ",")
	}
	opts := []nats.Option{}
	if resp.InboxPrefix != "" {
		opts = append(opts, nats.CustomInboxPrefix(resp.InboxPrefix))
	}
	if resp.NATSJWT != "" { // empty only against an unauthenticated dev server
		if *seedFile == "" {
			return errors.New("session has a NATS JWT: -nkey-seed is required")
		}
		seed, err := os.ReadFile(*seedFile) // #nosec G304 G703 -- operator-supplied path on their own machine
		if err != nil {
			return err
		}
		opts = append(opts, nats.UserJWTAndSeed(resp.NATSJWT, string(trim(seed))))
	}
	nc, err := nats.Connect(url, opts...)
	if err != nil {
		return err
	}
	defer nc.Close()
	sg, err := sig.NewNATS(nc, sig.SideClient, g.Dev, g.SID)
	if err != nil {
		return err
	}

	s, err := client.Dial(ctx, resp.SignedGrant, resp.DeviceICE, sg, client.Options{Key: key, Trust: trust, Device: *wantDev, Scope: *wantScope, IncludeLoopback: *loopback})
	if err != nil {
		return err
	}
	defer s.Close(0, "")
	fmt.Fprintf(os.Stderr, "ewproxy: connected via %s\n", s.Path().Kind)

	if mode == "stdio" {
		return forward.Stdio(ctx, s, rest[0], os.Stdin, os.Stdout)
	}
	ln, err := forward.Listen(ctx, s, rest[0], rest[1])
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Fprintf(os.Stderr, "ewproxy: forwarding %s -> %s\n", ln.Addr(), rest[1])
	select {
	case <-ctx.Done():
	case <-s.Done():
	}
	return nil
}

func trim(b []byte) []byte { return []byte(strings.TrimSpace(string(b))) }

func notifyCtx() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}
