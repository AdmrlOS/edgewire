package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/client"
	"github.com/AdmrlOS/edgewire/forward"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/server"
	"github.com/AdmrlOS/edgewire/signal"
)

func TestAPIClient(t *testing.T) {
	var deleted atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if r.Header.Get("X-Organization-ID") != "org1" {
			w.WriteHeader(400)
			io.WriteString(w, `{"code":400,"msg":"missing org","data":null}`)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/edgewire/token":
			if auth != "Bearer cred" {
				w.WriteHeader(401)
				io.WriteString(w, `{"code":401,"msg":"bad credential","data":null}`)
				return
			}
			var b struct{ Devices, Targets []string }
			json.NewDecoder(r.Body).Decode(&b)
			if len(b.Devices) != 1 || b.Devices[0] != "dev" || len(b.Targets) != 1 || b.Targets[0] != "http" {
				w.WriteHeader(400)
				io.WriteString(w, `{"code":400,"msg":"bad scope","data":null}`)
				return
			}
			io.WriteString(w, `{"code":0,"msg":"ok","data":{"token":"admrl_ew_x","id":"t1","expires_at":"2030-01-01T00:00:00Z","subject":{"kind":"user","id":"u"},"scope":{"organisation_id":"org1","devices":["dev"],"targets":["http"]}}}`)
		case "POST /v1/cli/edgewire/session":
			var rq sessionReq
			json.NewDecoder(r.Body).Decode(&rq)
			if auth != "Bearer admrl_ew_x" || rq.DeviceID != "dev" || rq.ClientPub.Ed25519 == "" || rq.NATSPub != "UNK" {
				http.Error(w, "bad", 400)
				return
			}
			io.WriteString(w, `{"code":0,"msg":"ok","data":{"session_id":"ew_1","device_id":"dev","device_name":"d","nats_urls":["nats://x"],"nats_jwt":"j","inbox_prefix":"_i.ew_1","expires_at":"2030-01-01T00:00:00Z"}}`)
		case "DELETE /v1/cli/edgewire/session/ew_1":
			deleted.Store(true)
			w.WriteHeader(204)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	a := &api{base: srv.URL + "/", org: "org1", hc: srv.Client()}
	ctx := context.Background()
	if _, _, err := a.token(ctx, "wrong", nil, nil); err == nil || !strings.Contains(err.Error(), "bad credential") {
		t.Fatalf("bad credential: %v", err)
	}
	if _, _, err := (&api{base: srv.URL, hc: srv.Client()}).token(ctx, "cred", []string{"dev"}, []string{"http"}); err == nil {
		t.Fatal("missing org header accepted")
	}
	tok, exp, err := a.token(ctx, "cred", []string{"dev"}, []string{"http"})
	if err != nil || tok != "admrl_ew_x" || exp.Year() != 2030 {
		t.Fatalf("%q %v %v", tok, exp, err)
	}
	rq := sessionReq{DeviceID: "dev", NATSPub: "UNK"}
	rq.ClientPub.Ed25519 = "AAAA"
	sr, err := a.openSession(ctx, tok, rq)
	if err != nil || sr.SessionID != "ew_1" || sr.DeviceID != "dev" || sr.InboxPrefix != "_i.ew_1" || sr.NATSURLs[0] != "nats://x" {
		t.Fatalf("%+v %v", sr, err)
	}
	if err := a.closeSession(ctx, tok, "ew_1"); err != nil || !deleted.Load() {
		t.Fatalf("delete: %v", err)
	}
}

// TestTokenResponseSchema decodes the exact backend envelope strictly, so a
// schema drift (e.g. subject back to a string) fails here.
func TestTokenResponseSchema(t *testing.T) {
	const body = `{"code":0,"msg":"ok","data":{"token":"admrl_ew_x","id":"t1","expires_at":"2030-01-01T00:00:00Z","subject":{"kind":"service_account","id":"sa1"},"scope":{"organisation_id":"org1","devices":["dev"],"targets":["http"]}}}`
	var env struct {
		Code int             `json:"code"`
		Msg  string          `json:"msg"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatal(err)
	}
	var r tokenResp
	dec := json.NewDecoder(strings.NewReader(string(env.Data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		t.Fatal(err)
	}
	if r.Subject.Kind != "service_account" || r.Subject.ID != "sa1" || r.Scope.OrganisationID != "org1" ||
		len(r.Scope.Devices) != 1 || len(r.Scope.Targets) != 1 || r.ID != "t1" {
		t.Fatalf("%+v", r)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) }))
	defer srv.Close()
	a := &api{base: srv.URL, org: "org1", hc: srv.Client()}
	if tok, _, err := a.token(context.Background(), "c", nil, nil); err != nil || tok != "admrl_ew_x" {
		t.Fatalf("%q %v", tok, err)
	}
}

func TestProxyAndRenew(t *testing.T) {
	eln, _ := net.Listen("tcp", "127.0.0.1:0") // device-side echo service
	defer eln.Close()
	go func() {
		for {
			c, err := eln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()

	env := testkit.NewEnv([]string{"http"}, nil)
	cs, ds := signal.NewMemPair()
	answer := make(chan signal.ICEInfo, 1)
	go func() {
		s, err := server.Accept(context.Background(), env.Signed, ds,
			forward.Targets{"http": {ID: "http", Kind: forward.KindTCP, Address: eln.Addr().String()}},
			server.Options{Trust: env.Trust, Key: env.DeviceKey, IncludeLoopback: true, Answer: func(i signal.ICEInfo) error { answer <- i; return nil }})
		if err == nil {
			t.Cleanup(func() { s.Close(0, "") })
		}
	}()
	s, err := client.Dial(context.Background(), env.Signed, <-answer, cs, client.Options{Key: env.ClientKey, Trust: env.Trust, IncludeLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(0, "")

	var renewed atomic.Int32
	newExp := time.Now().Add(20 * time.Minute)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/cli/edgewire/session/"+env.Grant.SID+"/renew" || r.Header.Get("Authorization") != "Bearer tok" || r.Header.Get("X-Organization-ID") != "org1" {
			http.NotFound(w, r)
			return
		}
		ng := *env.Grant
		ng.EXP = newExp.Unix()
		sg, err := env.Issuer.Sign(&ng)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		renewed.Add(1)
		json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "ok", "data": map[string]any{"signed_grant": sg, "expires_at": newExp}})
	}))
	defer srv.Close()

	pl, _ := net.Listen("tcp", "127.0.0.1:0")
	laddr := pl.Addr().String()
	pl.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		a := &api{base: srv.URL, org: "org1", hc: srv.Client()}
		// expiry in 600ms: renewal fires at ~400ms
		done <- serve(ctx, a, "tok", s, env.Grant.SID, env.Signed, time.Now().Add(600*time.Millisecond), laddr, "http", 100*time.Millisecond)
	}()

	var c net.Conn
	for i := 0; i < 100; i++ {
		if c, err = net.Dial("tcp", laddr); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("hello"))
	buf := make([]byte, 5)
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("%q %v", buf, err)
	}
	c.Close()
	for i := 0; i < 100 && renewed.Load() == 0; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if renewed.Load() == 0 {
		t.Fatal("grant never renewed")
	}
	time.Sleep(200 * time.Millisecond) // let RenewGrant complete
	if got := s.Grant().EXP; got != newExp.Unix() {
		t.Fatalf("session grant exp %d, want %d", got, newExp.Unix())
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
}
