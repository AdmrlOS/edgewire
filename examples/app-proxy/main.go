// Command app-proxy shows a customer application using EdgeWire against
// Admiral: it exchanges a credential for an EdgeWire token, opens a session
// to a device, and proxies a local TCP port to a device target (default the
// device's http target). See README.md.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/AdmrlOS/edgewire/client"
	"github.com/AdmrlOS/edgewire/forward"
	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
	"github.com/AdmrlOS/edgewire/session"
	sig "github.com/AdmrlOS/edgewire/signal"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
)

// api is a minimal Admiral API client.
type api struct {
	base string
	org  string // sent as X-Organization-ID on every /v1 call
	hc   *http.Client
}

// envelope is the wrapper around every Admiral backend response.
type envelope struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

func (a *api) do(ctx context.Context, method, path, bearer string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.base, "/")+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("X-Organization-ID", a.org)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var env envelope
	jerr := json.Unmarshal(b, &env)
	if resp.StatusCode/100 != 2 {
		msg := env.Msg
		if jerr != nil || msg == "" {
			msg = strings.TrimSpace(string(b))
		}
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, msg)
	}
	if out == nil || len(b) == 0 {
		return nil
	}
	if jerr != nil {
		return fmt.Errorf("%s %s: decode envelope: %w", method, path, jerr)
	}
	if env.Code/100 != 0 && env.Code/100 != 2 {
		return fmt.Errorf("%s %s: code %d: %s", method, path, env.Code, env.Msg)
	}
	if len(env.Data) == 0 || string(env.Data) == "null" {
		return nil
	}
	return json.Unmarshal(env.Data, out)
}

// tokenResp is the data of POST /v1/edgewire/token (backend
// edgeWireTokenResponse); subject is an iam.Subject object, not a string.
type tokenResp struct {
	Token     string    `json:"token"`
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expires_at"`
	Subject   struct {
		Kind    string `json:"kind"`
		ID      string `json:"id"`
		Display string `json:"display,omitempty"`
	} `json:"subject"`
	Scope struct {
		OrganisationID string   `json:"organisation_id"`
		Devices        []string `json:"devices"`
		Targets        []string `json:"targets"`
	} `json:"scope"`
}

// token exchanges a CLI/API/service-account credential for an EdgeWire token,
// optionally scoped to the given devices and targets.
func (a *api) token(ctx context.Context, cred string, devices, targets []string) (tok string, exp time.Time, err error) {
	var r tokenResp
	body := map[string]any{}
	if len(devices) > 0 {
		body["devices"] = devices
	}
	if len(targets) > 0 {
		body["targets"] = targets
	}
	err = a.do(ctx, "POST", "/v1/edgewire/token", cred, body, &r)
	return r.Token, r.ExpiresAt, err
}

type sessionReq struct {
	DeviceID  string   `json:"device_id"`
	Targets   []string `json:"targets"`
	Preset    string   `json:"preset"`
	ClientPub struct {
		Ed25519 string `json:"ed25519"`
		MLDSA65 string `json:"mldsa65"`
	} `json:"client_pub"`
	NATSPub string `json:"nats_pub"`
}

type sessionResp struct {
	SessionID   string            `json:"session_id"`
	DeviceID    string            `json:"device_id"`
	DeviceName  string            `json:"device_name"`
	SignedGrant grant.SignedGrant `json:"signed_grant"`
	DeviceICE   sig.ICEInfo       `json:"device_ice"`
	NATSURLs    []string          `json:"nats_urls"`
	NATSJWT     string            `json:"nats_jwt"`
	InboxPrefix string            `json:"inbox_prefix"`
	ExpiresAt   time.Time         `json:"expires_at"`
}

func (a *api) openSession(ctx context.Context, tok string, rq sessionReq) (sessionResp, error) {
	var r sessionResp
	err := a.do(ctx, "POST", "/v1/cli/edgewire/session", tok, rq, &r)
	return r, err
}

func (a *api) renew(ctx context.Context, tok, sid string, sg grant.SignedGrant) (grant.SignedGrant, time.Time, error) {
	var r struct {
		SignedGrant grant.SignedGrant `json:"signed_grant"`
		ExpiresAt   time.Time         `json:"expires_at"`
		NATSJWT     string            `json:"nats_jwt,omitempty"`
	}
	err := a.do(ctx, "POST", "/v1/cli/edgewire/session/"+sid+"/renew", tok, map[string]any{"signed_grant": sg}, &r)
	return r.SignedGrant, r.ExpiresAt, err
}

func (a *api) closeSession(ctx context.Context, tok, sid string) error {
	return a.do(ctx, "DELETE", "/v1/cli/edgewire/session/"+sid, tok, nil, nil)
}

// serve proxies listen -> target over s, renews the grant at two thirds of
// its remaining TTL, and logs path changes and stats until ctx ends or the
// session dies. It does not close s.
func serve(ctx context.Context, a *api, tok string, s session.Session, sid string, cur grant.SignedGrant, exp time.Time, listen, target string, statsEvery time.Duration) error {
	ln, err := forward.Listen(ctx, s, listen, target)
	if err != nil {
		return err
	}
	defer ln.Close()
	log.Printf("proxying %s -> device target %q via %s", ln.Addr(), target, s.Path().Kind)

	renewIn := func() time.Duration { return time.Until(exp) * 2 / 3 }
	renewT := time.NewTimer(renewIn())
	defer renewT.Stop()
	stats := time.NewTicker(statsEvery)
	defer stats.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-s.Done():
			return errors.New("session ended")
		case e := <-s.Events():
			switch e.Type {
			case session.EventPathChanged, session.EventDegraded:
				log.Printf("path %v: %s (rtt %v) %s", e.Type, e.Path.Kind, e.Path.RTT, e.Reason)
			default:
				log.Printf("event %v %s", e.Type, e.Reason)
			}
		case <-stats.C:
			st := s.Stats()
			log.Printf("stats: path=%s rtt=%v streams=%d/%d tx=%v rx=%v", st.Path.Kind, st.RTT, st.OpenStreams, st.TotalStreams, st.BytesTx, st.BytesRx)
		case <-renewT.C:
			sg, nexp, err := a.renew(ctx, tok, sid, cur)
			if err == nil {
				err = s.RenewGrant(ctx, sg)
			}
			if err != nil {
				return fmt.Errorf("renew: %w", err)
			}
			cur, exp = sg, nexp
			log.Printf("grant renewed, expires %s", exp.Format(time.RFC3339))
			renewT.Reset(renewIn())
		}
	}
}

func main() {
	apiURL := flag.String("api", "https://api.admrl.co", "Admiral API base URL")
	device := flag.String("device", "522001a8-6cb1-4e91-a113-dfb3f57b964d", "device ID")
	target := flag.String("target", "http", "device EdgeWire target ID")
	listen := flag.String("listen", "127.0.0.1:18080", "local listen address")
	trustFile := flag.String("trust", os.Getenv("ADMRL_EDGEWIRE_TRUST"), "issuer trust file (env ADMRL_EDGEWIRE_TRUST): JSON [{kid, scope, ed25519, mldsa65}], padded base64url, as served by the backend")
	org := flag.String("org", os.Getenv("ADMRL_ORG"), "organization ID (env ADMRL_ORG), sent as X-Organization-ID")
	flag.Parse()
	cred := os.Getenv("ADMRL_TOKEN")
	if *org == "" {
		log.Fatal("set -org or ADMRL_ORG to the organization ID")
	}
	if cred == "" {
		log.Fatal("set ADMRL_TOKEN to a CLI, API or service-account token")
	}
	if *trustFile == "" {
		log.Fatal("set -trust or ADMRL_EDGEWIRE_TRUST to the issuer trust file")
	}
	trust, err := grant.LoadTrustFile(*trustFile)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, &api{base: *apiURL, org: *org, hc: &http.Client{Timeout: 30 * time.Second}}, trust, cred, *device, *target, *listen); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, a *api, trust *grant.TrustStore, cred, device, target, listen string) error {
	tok, _, err := a.token(ctx, cred, []string{device}, []string{target})
	if err != nil {
		return fmt.Errorf("token: %w", err)
	}
	key, err := identity.Generate() // ephemeral: never written to disk
	if err != nil {
		return err
	}
	nk, err := nkeys.CreateUser()
	if err != nil {
		return err
	}
	seed, _ := nk.Seed()
	rq := sessionReq{DeviceID: device, Targets: []string{target}, Preset: "default"}
	rq.ClientPub.Ed25519, rq.ClientPub.MLDSA65 = key.Public().B64()
	rq.NATSPub, _ = nk.PublicKey()
	sr, err := a.openSession(ctx, tok, rq)
	if err != nil {
		return fmt.Errorf("session: %w", err)
	}
	// Whatever happens next, tell the backend the session is over.
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := a.closeSession(c, tok, sr.SessionID); err != nil {
			log.Printf("close session: %v", err)
		}
	}()

	opts := []nats.Option{nats.CustomInboxPrefix(sr.InboxPrefix), nats.UserJWTAndSeed(sr.NATSJWT, string(seed))}
	nc, err := nats.Connect(strings.Join(sr.NATSURLs, ","), opts...)
	if err != nil {
		return fmt.Errorf("nats: %w", err)
	}
	defer nc.Close()
	g, err := sr.SignedGrant.Decode()
	if err != nil {
		return err
	}
	sg, err := sig.NewNATS(nc, sig.SideClient, g.Dev, g.SID)
	if err != nil {
		return err
	}
	s, err := client.Dial(ctx, sr.SignedGrant, sr.DeviceICE, sg, client.Options{Key: key, Trust: trust, Device: device, Scope: grant.ScopeStandard, Application: grant.ApplicationWorkloadForward})
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer s.Close(session.OK, "client exit")
	return serve(ctx, a, tok, s, sr.SessionID, sr.SignedGrant, sr.ExpiresAt, listen, target, 30*time.Second)
}
