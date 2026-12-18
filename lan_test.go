package edgewire

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/lanauth"
	"github.com/AdmrlOS/edgewire/internal/lancred"
	"github.com/AdmrlOS/edgewire/internal/lanpolicy"
	"github.com/AdmrlOS/edgewire/internal/session"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
)

// lanDevice is a LAN device on 127.0.0.1 serving an echo "web" (tcp) for
// the credential of env.
type lanDevice struct {
	env      *testkit.LANEnv
	ln       *session.LANListener
	sessions atomic.Int32
	refuse   atomic.Bool
}

func newLANDevice(t *testing.T) *lanDevice {
	t.Helper()
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := uc.LocalAddr().(*net.UDPAddr).Port
	d := &lanDevice{env: testkit.NewLANEnv(time.Now(), port, "web")}
	d.env.CredBody.Org = tOrg // root tests use tOrg/tDev
	verify := func(_ context.Context, sid string, a *lanauth.LANAuth, _ net.Addr) (*session.LANAccept, error) {
		if d.refuse.Load() {
			return nil, &session.Error{Code: session.Revoked, Reason: "revoked"}
		}
		var ic *trustchain.SignedObject
		if len(a.IC.Body) > 0 {
			o := trustchain.SignedObject(a.IC)
			ic = &o
		}
		cred, pub, err := lancred.VerifyCredential(d.env.Chain(), trustchain.SignedObject(*a.Cred), ic, time.Now())
		if err == nil {
			err = cred.Admit(d.env.CertBody, 0, nil)
		}
		if err != nil {
			return nil, &session.Error{Code: session.ErrorCode(lancred.Code(err)), Reason: err.Error()}
		}
		return &session.LANAccept{Policy: lanpolicy.New(sid, cred, a.Cred.Body, a.Cred.KID, pub, d.env.DeviceKey.Public()),
			Cert: lanauth.Object(d.env.Cert), IC: lanauth.Object(d.env.Issuer.IC),
			Services: func(target string) (string, bool) { return session.ProtoTCP, target == "web" }}, nil
	}
	serve := func(c *session.Conn) {
		d.sessions.Add(1)
		for {
			s, _, err := c.AcceptStream(context.Background())
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(s, s); s.Close() }()
		}
	}
	d.ln, err = session.ListenLAN(context.Background(), session.LANListenConfig{Conn: uc,
		Handlers: map[string]session.Handler{session.ALPNLAN: session.LANHandler(session.LANServeConfig{Key: d.env.DeviceKey, VerifyCredential: verify, OnSession: serve})}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.ln.Close() })
	return d
}

// reissue re-signs the device certificate and credential for tOrg/tDev.
func (d *lanDevice) reissue(t *testing.T) {
	t.Helper()
	cb := *d.env.CertBody
	cb.Dev, cb.Org = tDev, tOrg
	cert, err := d.env.Issuer.SignCert(cb)
	if err != nil {
		t.Fatal(err)
	}
	d.env.Cert, d.env.CertBody = cert, &cb
	cr := *d.env.CredBody
	cr.Org, cr.Devs = tOrg, []string{tDev}
	cred, err := d.env.Issuer.SignCred(cr)
	if err != nil {
		t.Fatal(err)
	}
	d.env.Cred, d.env.CredBody = cred, &cr
}

// install writes the holder key and a credential file for api into dir.
func (d *lanDevice) install(t *testing.T, dir, api string) {
	t.Helper()
	if err := d.env.HolderKey.Save(dir, holderKeyName); err != nil {
		t.Fatal(err)
	}
	c := NewClient(ClientOptions{LANDir: dir})
	f := &lanFile{API: api, Org: tOrg, ID: d.env.CredBody.ID, Credential: d.env.Cred, DeviceCerts: []lancred.Signed{d.env.Cert},
		IssuerCerts: []trustchain.SignedObject{d.env.Issuer.IC}, Addrs: map[string]string{}, FetchedAt: time.Now()}
	if err := c.saveLANFile(f); err != nil {
		t.Fatal(err)
	}
}

// fakeCP is a control plane whose session endpoint behaves as mode says.
type fakeCP struct {
	srv   *httptest.Server
	calls atomic.Int32
	mode  atomic.Value // string
}

func newFakeCP(t *testing.T, mode string) *fakeCP {
	t.Helper()
	f := &fakeCP{}
	f.mode.Store(mode)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		env := func(status int, code string) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"code":1,"msg":"x","data":{"error_code":"` + code + `"}}`))
		}
		switch f.mode.Load().(string) {
		case "stall":
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		case "proxy503":
			w.WriteHeader(503)
			_, _ = w.Write([]byte("<html>upstream unavailable</html>"))
		case "proxy502":
			w.WriteHeader(502)
		case "device_unreachable":
			env(504, "device_unreachable")
		case "device_unreachable409":
			env(409, "device_unreachable")
		case "403":
			env(403, "forbidden")
		case "404":
			env(404, "not_found")
		case "401":
			env(401, "")
		case "500":
			env(500, "grant_rejected")
		case "503env":
			env(503, "unavailable")
		case "reset":
			hj, ok := w.(http.Hijacker)
			if ok {
				c, _, _ := hj.Hijack()
				c.Close()
			}
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

type lanCase struct {
	d      *lanDevice
	dir    string
	client *Client
	api    string
}

func newLANCase(t *testing.T, api string) *lanCase {
	t.Helper()
	credEnv(t)
	clearTrustEnv(t)
	d := newLANDevice(t)
	d.reissue(t)
	dir := t.TempDir()
	d.install(t, dir, api)
	c := NewClient(ClientOptions{TrustJSON: d.env.TrustJSON, LANDir: dir, IncludeLoopback: true})
	c.resolveLAN = func(context.Context, *lancred.DeviceCert) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	t.Cleanup(func() { c.Close() })
	return &lanCase{d: d, dir: dir, client: c, api: api}
}

func (lc *lanCase) open(t *testing.T, mode LANMode) (*Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return lc.client.Open(ctx, Options{DeviceID: tDev, OrgID: tOrg, Service: "web", Credential: "admrl_ew_test", APIURL: lc.api, LAN: mode})
}

func shortBudgets(t *testing.T) {
	t.Helper()
	ob, od := firstResponseBudget, cloudDownFor
	firstResponseBudget, cloudDownFor = 300*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() { firstResponseBudget, cloudDownFor = ob, od })
}

func TestLANDecisionFallsBackWhenUnreachable(t *testing.T) {
	shortBudgets(t)
	for _, mode := range []string{"stall", "proxy503", "proxy502", "device_unreachable", "device_unreachable409", "reset"} {
		t.Run(mode, func(t *testing.T) {
			cp := newFakeCP(t, mode)
			lc := newLANCase(t, cp.srv.URL)
			start := time.Now()
			conn, err := lc.open(t, LANAuto)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			echoOnce(t, conn)
			if mode == "stall" && time.Since(start) > 5*time.Second {
				t.Fatalf("stall not bounded by the first-response budget: %v", time.Since(start))
			}
			if conn.Path().Kind.String() != "direct" {
				t.Fatalf("path %v", conn.Path().Kind)
			}
			down := lc.client.cloudDown(cp.srv.URL)
			if down != !strings.HasPrefix(mode, "device_unreachable") {
				t.Fatalf("cloud-down marker %v", down)
			}
		})
	}
}

func TestLANDecisionDNSFailure(t *testing.T) {
	shortBudgets(t)
	lc := newLANCase(t, "https://edgewire-lan-test.invalid")
	conn, err := lc.open(t, LANAuto)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestLANDecisionConnectTimeout(t *testing.T) {
	shortBudgets(t)
	// A listener that never accepts: the TCP handshake completes in the
	// backlog but no response ever arrives; the budget fires.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	lc := newLANCase(t, "http://"+ln.Addr().String())
	conn, err := lc.open(t, LANAuto)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestLANDecisionCloudVerdictsNeverFallBack(t *testing.T) {
	shortBudgets(t)
	for _, tc := range []struct {
		mode string
		want error
	}{{"403", ErrNotAuthorised}, {"404", ErrDeviceNotFound}, {"401", ErrNotAuthenticated}, {"500", ErrInternal}, {"503env", ErrUnavailable}} {
		t.Run(tc.mode, func(t *testing.T) {
			cp := newFakeCP(t, tc.mode)
			lc := newLANCase(t, cp.srv.URL)
			if _, err := lc.open(t, LANAuto); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if n := lc.d.sessions.Load(); n != 0 {
				t.Fatalf("%d LAN sessions after a cloud verdict", n)
			}
			if lc.client.cloudDown(cp.srv.URL) {
				t.Fatal("cloud-down marker set by a cloud verdict")
			}
		})
	}
}

func TestLANDecisionMarkerExpiryAndSessionSurvival(t *testing.T) {
	shortBudgets(t)
	cp := newFakeCP(t, "proxy503")
	lc := newLANCase(t, cp.srv.URL)
	first, err := lc.open(t, LANAuto)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	calls := cp.calls.Load()
	// Marker set: the next Open goes to LAN without a control-plane call
	// and joins the LAN session.
	second, err := lc.open(t, LANAuto)
	if err != nil {
		t.Fatal(err)
	}
	second.Close()
	if cp.calls.Load() != calls || lc.d.sessions.Load() != 1 {
		t.Fatalf("calls %d->%d sessions %d", calls, cp.calls.Load(), lc.d.sessions.Load())
	}
	// Cloud recovers with a verdict (403); after the marker expires the next
	// Open asks the cloud again and gets its verdict, not the LAN session.
	cp.mode.Store("403")
	time.Sleep(cloudDownFor + 50*time.Millisecond)
	if _, err := lc.open(t, LANAuto); !errors.Is(err, ErrNotAuthorised) {
		t.Fatalf("after marker expiry: %v", err)
	}
	if cp.calls.Load() == calls {
		t.Fatal("cloud not tried after marker expiry")
	}
	// The established LAN session survives the cloud's recovery.
	echoOnce(t, first)
}

func TestLANOnlyMakesNoControlPlaneCall(t *testing.T) {
	cp := newFakeCP(t, "403")
	lc := newLANCase(t, cp.srv.URL)
	conn, err := lc.open(t, LANOnly)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echoOnce(t, conn)
	if cp.calls.Load() != 0 {
		t.Fatalf("%d control-plane calls", cp.calls.Load())
	}
	// Never: the cloud verdict, no LAN.
	if _, err := lc.open(t, LANNever); !errors.Is(err, ErrNotAuthorised) {
		t.Fatal(err)
	}
	// A service outside the credential is refused before any dial.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := lc.client.Open(ctx, Options{DeviceID: tDev, OrgID: tOrg, Service: "other", Credential: "admrl_ew_test", APIURL: lc.api, LAN: LANOnly}); !errors.Is(err, ErrNotAuthenticated) {
		t.Fatalf("uncovered service: %v", err)
	}
}

func TestLANFailureKeepsCloudErrorKind(t *testing.T) {
	shortBudgets(t)
	cp := newFakeCP(t, "proxy503")
	lc := newLANCase(t, cp.srv.URL)
	lc.d.refuse.Store(true)
	_, err := lc.open(t, LANAuto)
	var e *Error
	if !errors.As(err, &e) || e.Kind != "unavailable" || !strings.Contains(e.Reason, "LAN: edgewire: revoked") {
		t.Fatalf("got %v", err)
	}
}

func TestLANWrongDeviceAddressFails(t *testing.T) {
	cp := newFakeCP(t, "403")
	lc := newLANCase(t, cp.srv.URL)
	other := newLANDevice(t) // a different device (dev 2222...) on another port
	lc.client.resolveLAN = func(context.Context, *lancred.DeviceCert) ([]netip.Addr, error) { return nil, errors.New("no answer") }
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := lc.client.Open(ctx, Options{DeviceID: tDev, OrgID: tOrg, Service: "web", Credential: "admrl_ew_test", APIURL: lc.api, LAN: LANOnly, LANAddr: other.ln.Addr().String()})
	if err == nil {
		t.Fatal("connected to the wrong device")
	}
	// The right explicit address works and is cached for the next Open.
	_, err = lc.client.Open(ctx, Options{DeviceID: tDev, OrgID: tOrg, Service: "web", Credential: "admrl_ew_test", APIURL: lc.api, LAN: LANOnly, LANAddr: lc.d.ln.Addr().String(), PoolIdle: -1})
	if err != nil {
		t.Fatal(err)
	}
	files := lc.client.loadLANFiles(lc.api, tOrg)
	if len(files) != 1 || files[0].Addrs[tDev] != lc.d.ln.Addr().String() {
		t.Fatalf("address not cached: %+v", files)
	}
}

// Without a LAN credential auto changes nothing: no LAN state is touched,
// the control plane sees the same single request.
func TestLANAutoInertWithoutCredential(t *testing.T) {
	credEnv(t)
	clearTrustEnv(t)
	dir := t.TempDir()
	cp := newFakeCP(t, "proxy503")
	c := NewClient(ClientOptions{LANDir: dir})
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := c.Open(ctx, Options{DeviceID: tDev, OrgID: tOrg, Service: "web", Credential: "admrl_ew_test", APIURL: cp.srv.URL})
	if !errors.Is(err, ErrInternal) && !errors.Is(err, ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
	var e *Error
	if errors.As(err, &e) && strings.Contains(e.Reason, "LAN") {
		t.Fatalf("LAN reason without a credential: %v", err)
	}
	if c.cloudDown(cp.srv.URL) {
		t.Fatal("marker set without a LAN credential")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("LAN dir written: %v", ents)
	}
	if cp.calls.Load() != 1 {
		t.Fatalf("%d calls", cp.calls.Load())
	}
}

func TestLANStoreRefusesUnsafeFiles(t *testing.T) {
	cp := newFakeCP(t, "403")
	lc := newLANCase(t, cp.srv.URL)
	o := Options{DeviceID: tDev, OrgID: tOrg, Service: "web", APIURL: cp.srv.URL}
	if lc.client.lanCandidate(o) == nil {
		t.Fatal("valid store not found")
	}
	key := filepath.Join(lc.dir, holderKeyName)
	if err := os.Chmod(key, 0o640); err != nil {
		t.Fatal(err)
	}
	if lc.client.lanCandidate(o) != nil {
		t.Fatal("group-readable holder key accepted")
	}
	_ = os.Chmod(key, 0o600)
	// A symlinked holder key is refused.
	moved := filepath.Join(t.TempDir(), "k")
	if err := os.Rename(key, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, key); err != nil {
		t.Fatal(err)
	}
	if lc.client.lanCandidate(o) != nil {
		t.Fatal("symlinked holder key accepted")
	}
	_ = os.Remove(key)
	_ = os.Rename(moved, key)
	// A symlinked credential file is skipped, as is a world-writable one.
	cdir, _ := lc.client.credDir(cp.srv.URL, tOrg)
	cf := filepath.Join(cdir, lc.d.env.CredBody.ID+".json")
	b, _ := os.ReadFile(cf)
	elsewhere := filepath.Join(t.TempDir(), "c.json")
	_ = os.WriteFile(elsewhere, b, 0o600)
	_ = os.Remove(cf)
	_ = os.Symlink(elsewhere, cf)
	if lc.client.lanCandidate(o) != nil {
		t.Fatal("symlinked credential accepted")
	}
	_ = os.Remove(cf)
	_ = os.WriteFile(cf, b, 0o600)
	_ = os.Chmod(cf, 0o666)
	if lc.client.lanCandidate(o) != nil {
		t.Fatal("world-writable credential accepted")
	}
	_ = os.Chmod(cf, 0o600)
	if lc.client.lanCandidate(o) == nil {
		t.Fatal("restored store not found")
	}
	if st, _ := os.Stat(cf); st.Mode().Perm() != 0o600 {
		t.Fatalf("credential mode %v", st.Mode().Perm())
	}
	// A credential for another holder key is not a candidate.
	other, _ := identity.Generate()
	_ = os.Remove(key)
	_ = other.Save(lc.dir, holderKeyName)
	if lc.client.lanCandidate(o) != nil {
		t.Fatal("credential of another holder accepted")
	}
}

func TestLANCandidateRejectsExpiredAndUncertified(t *testing.T) {
	cp := newFakeCP(t, "403")
	lc := newLANCase(t, cp.srv.URL)
	o := Options{DeviceID: tDev, OrgID: tOrg, Service: "web", APIURL: cp.srv.URL}
	// Trust file with the issuer as a legacy entry and no root: the
	// credential's issuer is not certified for LAN.
	ed, ml := lc.d.env.Issuer.Key.Public().B64()
	legacy, _ := json.Marshal([]map[string]any{{"kid": lc.d.env.Issuer.Cert.KID, "scope": "standard", "ed25519": ed, "mldsa65": ml}})
	c := NewClient(ClientOptions{TrustJSON: legacy, LANDir: lc.dir})
	defer c.Close()
	if c.lanCandidate(o) != nil {
		t.Fatal("legacy issuer accepted for LAN")
	}
	if o.DeviceID = "99999999-9999-4999-8999-999999999999"; lc.client.lanCandidate(o) != nil {
		t.Fatal("other device covered")
	}
}

func TestSARefreshIssuesAndStores(t *testing.T) {
	credEnv(t)
	clearTrustEnv(t)
	d := newLANDevice(t)
	d.reissue(t)
	var holder atomic.Value
	var issues atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/oauth/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "jwt", "expires_in": 3600})
		case r.URL.Path == "/v1/edgewire/lan/credentials" && r.Method == http.MethodPost:
			issues.Add(1)
			if r.Header.Get("Authorization") != "Bearer jwt" {
				w.WriteHeader(401)
				return
			}
			var req struct {
				Holder struct{ Ed25519, Mldsa65 string } `json:"holder_pub"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			pub, err := identity.ParseB64(req.Holder.Ed25519, req.Holder.Mldsa65)
			if err != nil {
				w.WriteHeader(400)
				return
			}
			holder.Store(pub)
			cr := *d.env.CredBody
			cr.HolderPub = pub
			cred, _ := d.env.Issuer.SignCred(cr)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"id": cr.ID, "credential": cred, "device_certs": []any{d.env.Cert}, "issuer_certs": []any{d.env.Issuer.IC}}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	c := NewClient(ClientOptions{TrustJSON: d.env.TrustJSON, LANDir: dir})
	defer c.Close()
	o, err := defaults(Options{DeviceID: tDev, OrgID: tOrg, Service: "web", APIURL: srv.URL, Credential: keyJSON(srv.URL, tOrg, "client")})
	if err != nil {
		t.Fatal(err)
	}
	c.maybeRefreshLAN(o, false) // no lan_available and nothing stored: no call
	c.bg.Wait()
	if issues.Load() != 0 {
		t.Fatalf("%d issues without lan_available", issues.Load())
	}
	c.maybeRefreshLAN(o, true)
	c.maybeRefreshLAN(o, true) // hourly: the second call does nothing
	c.bg.Wait()
	if issues.Load() != 1 {
		t.Fatalf("%d issues", issues.Load())
	}
	k, err := identity.Load(dir, holderKeyName)
	if err != nil || !k.Public().Equal(holder.Load().(identity.PublicKey)) {
		t.Fatalf("holder key not stored: %v", err)
	}
	if c.lanCandidate(o) == nil {
		t.Fatal("issued credential not usable")
	}
}

// The open response's lan_available drives the background issue for any
// parent credential (spec/lan.md 3.2.1), and only for the opened tuple.
func TestLANAvailableTriggersIssueForCLILogin(t *testing.T) {
	credEnv(t)
	clearTrustEnv(t)
	d := newLANDevice(t)
	d.reissue(t)
	var issues atomic.Int32
	var gotAuth, gotTargets atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/edgewire/lan/credentials" || r.Method != http.MethodPost {
			w.WriteHeader(404)
			return
		}
		issues.Add(1)
		gotAuth.Store(r.Header.Get("Authorization"))
		var req struct {
			Holder  struct{ Ed25519, Mldsa65 string } `json:"holder_pub"`
			Devices []string                          `json:"devices"`
			Targets []string                          `json:"targets"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotTargets.Store(strings.Join(req.Devices, ",") + "|" + strings.Join(req.Targets, ","))
		pub, err := identity.ParseB64(req.Holder.Ed25519, req.Holder.Mldsa65)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		cr := *d.env.CredBody
		cr.HolderPub = pub
		cred, _ := d.env.Issuer.SignCred(cr)
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"id": cr.ID, "credential": cred, "device_certs": []any{d.env.Cert}, "issuer_certs": []any{d.env.Issuer.IC}}})
	}))
	defer srv.Close()
	dir := t.TempDir()
	t.Setenv("ADMRL_LAN_DIR", "")
	t.Setenv("ADMRL_CONFIG_DIR", dir) // default store location, no explicit LAN option
	c := NewClient(ClientOptions{TrustJSON: d.env.TrustJSON})
	defer c.Close()
	o, err := defaults(Options{DeviceID: tDev, OrgID: tOrg, Service: "web", APIURL: srv.URL, Credential: "admrl_cli_login"})
	if err != nil {
		t.Fatal(err)
	}
	c.maybeRefreshLAN(o, true)
	c.bg.Wait()
	if issues.Load() != 1 || gotAuth.Load() != "Bearer admrl_cli_login" || gotTargets.Load() != tDev+"|web" {
		t.Fatalf("issues=%d auth=%v scope=%v", issues.Load(), gotAuth.Load(), gotTargets.Load())
	}
	if c.lanCandidate(o) == nil {
		t.Fatal("issued credential not usable from the default store")
	}
	// Another organisation never sees it.
	other := o
	other.OrgID = "55555555-5555-4555-8555-555555555555"
	if c.lanCandidate(other) != nil {
		t.Fatal("credential usable in another organisation")
	}
	// LAN never: no call at all.
	never := o
	never.LAN, never.Service = LANNever, "db"
	c.maybeRefreshLAN(never, true)
	c.bg.Wait()
	if issues.Load() != 1 {
		t.Fatal("LANNever issued")
	}
}
