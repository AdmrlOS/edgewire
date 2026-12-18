package edgewire

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	tDev     = "11111111-1111-4111-8111-111111111111"
	tOrg     = "22222222-2222-4222-8222-222222222222"
	tOrg2    = "33333333-3333-4333-8333-333333333333"
	tSecret  = "sacs_supersecretvalue"
	tCLITok  = "admrl_cli_secretlogin"
	tCachedE = "admrl_ew_cachedfromcli"
)

// credEnv isolates every credential source and returns the CLI config dir.
func credEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, k := range []string{"ADMRL_TOKEN", "ADMRL_API", "ADMRL_ORG", "ADMRL_SERVICE_ACCOUNT_KEY", "ADMRL_SERVICE_ACCOUNT_KEY_FILE", "ADMRL_CREDENTIALS_FILE"} {
		t.Setenv(k, "")
	}
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	old := mountedCredentialsFile
	mountedCredentialsFile = filepath.Join(dir, "absent", "credentials.json")
	t.Cleanup(func() { mountedCredentialsFile = old })
	return dir
}

func keyJSON(api, org, client string) string {
	b, _ := json.Marshal(map[string]string{"type": saKeyType, "api": api, "organisation_id": org, "service_account_id": "sa_1", "key_id": "k1", "client_id": client, "client_secret": tSecret, "future_field": "ignored"})
	return string(b)
}

func writeFile(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeCLI(t *testing.T, dir, api, org string, exp time.Time, ew ...map[string]any) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"api": api, "token": tCLITok, "user_id": "u1", "expires_at": exp.Format(time.RFC3339), "org": org, "edgewire": ew})
	writeFile(t, filepath.Join(dir, "credentials.json"), string(b))
}

// fakeAPI is an httptest control plane for OAuth, exchange and revocation.
type fakeAPI struct {
	*httptest.Server
	mu         sync.Mutex
	oauth      int
	exchanges  []string // bearer per exchange
	revoked    []string
	revBearer  []string
	jwtTTL     time.Duration
	reject     map[string]bool // bearers answered with 401 by /v1/edgewire/token
	badClient  bool
	revokeWait time.Duration
	ttls       []float64
}

func newFakeAPI(t *testing.T) *fakeAPI {
	f := &fakeAPI{jwtTTL: time.Hour, reject: map[string]bool{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch {
		case r.URL.Path == "/v1/oauth/token" && r.Method == http.MethodPost:
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			if f.badClient || req["grant_type"] != "client_credentials" || req["client_secret"] != tSecret {
				w.WriteHeader(401)
				fmt.Fprint(w, `{"error":"invalid_client","error_description":"bad"}`)
				return
			}
			f.oauth++
			exp := time.Now().Add(f.jwtTTL)
			json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("eyJ.jwt%d.%s", f.oauth, req["client_id"]), "token_type": "Bearer", "expires_in": int(f.jwtTTL.Seconds()), "expires_at": exp.Unix()})
		case r.URL.Path == "/v1/edgewire/token" && r.Method == http.MethodPost:
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			if f.reject[bearer] || r.Header.Get("X-Organization-ID") == "" {
				w.WriteHeader(401)
				fmt.Fprint(w, `{"code":401,"data":{}}`)
				return
			}
			ttl, _ := req["ttl_seconds"].(float64)
			f.ttls = append(f.ttls, ttl)
			f.exchanges = append(f.exchanges, bearer)
			n := len(f.exchanges)
			json.NewEncoder(w).Encode(map[string]any{"code": 200, "data": map[string]any{"token": fmt.Sprintf("admrl_ew_minted%d", n), "id": fmt.Sprintf("tok%d", n), "expires_at": time.Now().Add(time.Duration(ttl) * time.Second), "subject": map[string]string{"kind": "service_account", "id": "sa_1"}}})
		case strings.HasPrefix(r.URL.Path, "/v1/edgewire/token/") && r.Method == http.MethodDelete:
			if f.revokeWait > 0 {
				f.mu.Unlock()
				time.Sleep(f.revokeWait)
				f.mu.Lock()
			}
			f.revoked = append(f.revoked, strings.TrimPrefix(r.URL.Path, "/v1/edgewire/token/"))
			f.revBearer = append(f.revBearer, bearer)
			fmt.Fprint(w, `{"code":200,"data":{}}`)
		default:
			w.WriteHeader(503)
			fmt.Fprint(w, `{"code":503,"data":{}}`)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeAPI) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.oauth, len(f.exchanges)
}

func resolve(t *testing.T, o Options) (Options, error) {
	t.Helper()
	o.DeviceID, o.Service = tDev, "web"
	return defaults(o)
}

func noSecrets(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, s := range []string{tSecret, tCLITok, tCachedE, "eyJ.", "admrl_ew_minted"} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error text leaks a credential (%d bytes)", len(err.Error()))
		}
	}
}

func TestCredentialSourcesAlone(t *testing.T) {
	const api = "https://api.example.test"
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, dir string) Options
		check func(o Options) bool
	}{
		{"option bearer", func(t *testing.T, _ string) Options { return Options{Credential: "admrl_cli_x", OrgID: tOrg} }, func(o Options) bool { return o.cred.bearer == "admrl_cli_x" }},
		{"option key", func(t *testing.T, _ string) Options { return Options{Credential: keyJSON(api, tOrg, "saci_opt")} }, func(o Options) bool { return o.cred.sa.ClientID == "saci_opt" }},
		{"ADMRL_TOKEN", func(t *testing.T, _ string) Options { t.Setenv("ADMRL_TOKEN", "eyJ.a.b"); return Options{OrgID: tOrg} }, func(o Options) bool { return o.cred.bearer == "eyJ.a.b" }},
		{"ADMRL_TOKEN key", func(t *testing.T, _ string) Options {
			t.Setenv("ADMRL_TOKEN", keyJSON(api, tOrg, "saci_env"))
			return Options{}
		}, func(o Options) bool { return o.cred.sa.ClientID == "saci_env" }},
		{"SA inline", func(t *testing.T, _ string) Options {
			t.Setenv("ADMRL_SERVICE_ACCOUNT_KEY", keyJSON(api, tOrg, "saci_inline"))
			return Options{}
		}, func(o Options) bool { return o.cred.sa.ClientID == "saci_inline" }},
		{"SA file", func(t *testing.T, dir string) Options {
			t.Setenv("ADMRL_SERVICE_ACCOUNT_KEY_FILE", writeFile(t, filepath.Join(dir, "k.json"), keyJSON(api, tOrg, "saci_file")))
			return Options{}
		}, func(o Options) bool { return o.cred.sa.ClientID == "saci_file" }},
		{"ADMRL_CREDENTIALS_FILE", func(t *testing.T, dir string) Options {
			t.Setenv("ADMRL_CREDENTIALS_FILE", writeFile(t, filepath.Join(dir, "w.json"), keyJSON(api, tOrg, "saci_wl")))
			return Options{}
		}, func(o Options) bool { return o.cred.sa.ClientID == "saci_wl" }},
		{"mounted default", func(t *testing.T, _ string) Options {
			writeFile(t, mountedCredentialsFile, keyJSON(api, tOrg, "saci_mount"))
			return Options{}
		}, func(o Options) bool { return o.cred.sa.ClientID == "saci_mount" }},
		{"CLI login", func(t *testing.T, dir string) Options {
			writeCLI(t, dir, api+"/", tOrg, time.Now().Add(time.Hour))
			return Options{}
		}, func(o Options) bool { return o.cred.bearer == tCLITok }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := credEnv(t)
			o, err := resolve(t, tc.setup(t, dir))
			noSecrets(t, err)
			if err != nil || !tc.check(o) || o.OrgID != tOrg {
				t.Fatalf("err=%v org=%s", err, o.OrgID)
			}
			if o.cred.sa == nil && o.cred.bearer != "admrl_cli_x" && o.cred.bearer != "eyJ.a.b" && o.APIURL != api {
				t.Fatalf("api %s", o.APIURL)
			}
		})
	}
}

func TestCredentialPrecedence(t *testing.T) {
	const api = "https://api.example.test"
	dir := credEnv(t)
	writeCLI(t, dir, api, tOrg, time.Now().Add(time.Hour))
	writeFile(t, mountedCredentialsFile, keyJSON(api, tOrg, "saci_mount"))
	got := func(o Options) string {
		t.Helper()
		r, err := resolve(t, o)
		if err != nil {
			t.Fatal(err)
		}
		if r.cred.sa != nil {
			return r.cred.sa.ClientID
		}
		return r.cred.bearer
	}
	// SA beats CLI login when both are present.
	if g := got(Options{}); g != "saci_mount" {
		t.Fatalf("mounted vs CLI: %s", g)
	}
	t.Setenv("ADMRL_CREDENTIALS_FILE", writeFile(t, filepath.Join(dir, "w.json"), keyJSON(api, tOrg, "saci_wl")))
	if g := got(Options{}); g != "saci_wl" {
		t.Fatalf("ADMRL_CREDENTIALS_FILE vs mounted: %s", g)
	}
	t.Setenv("ADMRL_SERVICE_ACCOUNT_KEY", keyJSON(api, tOrg, "saci_inline"))
	if g := got(Options{}); g != "saci_inline" {
		t.Fatalf("SA env vs file: %s", g)
	}
	t.Setenv("ADMRL_TOKEN", "eyJ.env")
	if g := got(Options{OrgID: tOrg}); g != "eyJ.env" {
		t.Fatalf("ADMRL_TOKEN vs SA: %s", g)
	}
	if g := got(Options{OrgID: tOrg, Credential: "admrl_cli_opt"}); g != "admrl_cli_opt" {
		t.Fatalf("option vs env: %s", g)
	}
}

func TestCLILoginSkippedWithReasons(t *testing.T) {
	dir := credEnv(t)
	writeCLI(t, dir, "https://other.example.test", tOrg, time.Now().Add(time.Hour))
	t.Setenv("ADMRL_API", "https://api.example.test")
	_, err := resolve(t, Options{})
	noSecrets(t, err)
	if !errors.Is(err, ErrNotAuthenticated) || !strings.Contains(err.Error(), "CLI login is for https://other.example.test") || !strings.Contains(err.Error(), "ADMRL_TOKEN not set") {
		t.Fatalf("different API: %v", err)
	}
	t.Setenv("ADMRL_API", "")
	writeCLI(t, dir, "https://api.example.test", tOrg, time.Now().Add(30*time.Second)) // inside the 1 min margin
	_, err = resolve(t, Options{})
	noSecrets(t, err)
	if !errors.Is(err, ErrNotAuthenticated) || !strings.Contains(err.Error(), "CLI login expired: run admrl login") {
		t.Fatalf("expired: %v", err)
	}
	os.Remove(filepath.Join(dir, "credentials.json"))
	if _, err = resolve(t, Options{}); !errors.Is(err, ErrNotAuthenticated) || !strings.Contains(err.Error(), "no CLI login") {
		t.Fatalf("absent: %v", err)
	}
}

func TestMalformedKeysError(t *testing.T) {
	dir := credEnv(t)
	writeCLI(t, dir, "https://api.admrl.co", tOrg, time.Now().Add(time.Hour)) // must not be fallen through to
	for name, set := range map[string]func(){
		"inline bad json": func() { t.Setenv("ADMRL_SERVICE_ACCOUNT_KEY", `{"type":`) },
		"inline no secret": func() {
			t.Setenv("ADMRL_SERVICE_ACCOUNT_KEY", `{"type":"admrl_service_account_key","client_id":"saci_x"}`)
		},
		"wrong type": func() {
			t.Setenv("ADMRL_SERVICE_ACCOUNT_KEY", `{"type":"other","client_id":"saci_x","client_secret":"`+tSecret+`"}`)
		},
		"file malformed": func() {
			t.Setenv("ADMRL_SERVICE_ACCOUNT_KEY_FILE", writeFile(t, filepath.Join(dir, "bad.json"), "not json "+tSecret))
		},
		"file missing":    func() { t.Setenv("ADMRL_SERVICE_ACCOUNT_KEY_FILE", filepath.Join(dir, "missing.json")) },
		"mounted invalid": func() { writeFile(t, mountedCredentialsFile, `{"client_secret":"`+tSecret+`"}`) },
		"token key json":  func() { t.Setenv("ADMRL_TOKEN", `{"type":"admrl_service_account_key","client_secret":"`+tSecret+`"}`) },
		"both SA env": func() {
			t.Setenv("ADMRL_SERVICE_ACCOUNT_KEY", keyJSON("", tOrg, "saci_a"))
			t.Setenv("ADMRL_SERVICE_ACCOUNT_KEY_FILE", writeFile(t, filepath.Join(dir, "k.json"), keyJSON("", tOrg, "saci_b")))
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, k := range []string{"ADMRL_TOKEN", "ADMRL_SERVICE_ACCOUNT_KEY", "ADMRL_SERVICE_ACCOUNT_KEY_FILE"} {
				t.Setenv(k, "")
			}
			os.Remove(mountedCredentialsFile)
			set()
			_, err := resolve(t, Options{})
			noSecrets(t, err)
			if !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestOrgAndAPIFallbacks(t *testing.T) {
	dir := credEnv(t)
	// Key file supplies org and api.
	t.Setenv("ADMRL_SERVICE_ACCOUNT_KEY", keyJSON("https://key.example.test/", tOrg, "saci_k"))
	o, err := resolve(t, Options{})
	if err != nil || o.OrgID != tOrg || o.APIURL != "https://key.example.test" {
		t.Fatalf("key fallback: %v %s %s", err, o.OrgID, o.APIURL)
	}
	// Option and env beat the key file.
	t.Setenv("ADMRL_ORG", tOrg2)
	t.Setenv("ADMRL_API", "https://env.example.test")
	if o, err = resolve(t, Options{}); err != nil || o.OrgID != tOrg2 || o.APIURL != "https://env.example.test" {
		t.Fatalf("env: %v %s %s", err, o.OrgID, o.APIURL)
	}
	if o, err = resolve(t, Options{OrgID: tOrg, APIURL: "https://opt.example.test"}); err != nil || o.OrgID != tOrg || o.APIURL != "https://opt.example.test" {
		t.Fatalf("option: %v %s %s", err, o.OrgID, o.APIURL)
	}
	// Unsafe API from a key file is refused.
	t.Setenv("ADMRL_API", "")
	t.Setenv("ADMRL_SERVICE_ACCOUNT_KEY", keyJSON("http://evil.example.test", tOrg, "saci_k"))
	if _, err = resolve(t, Options{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("unsafe key api: %v", err)
	}
	// Key without org or api: default API, org required.
	t.Setenv("ADMRL_ORG", "")
	t.Setenv("ADMRL_SERVICE_ACCOUNT_KEY", keyJSON("", "", "saci_k"))
	if _, err = resolve(t, Options{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("missing org: %v", err)
	}
	if o, err = resolve(t, Options{OrgID: tOrg}); err != nil || o.APIURL != defaultAPI {
		t.Fatalf("default api: %v %s", err, o.APIURL)
	}
	// CLI login supplies api and org when nothing else does.
	t.Setenv("ADMRL_SERVICE_ACCOUNT_KEY", "")
	writeCLI(t, dir, "http://127.0.0.1:9/", tOrg2, time.Now().Add(time.Hour))
	if o, err = resolve(t, Options{}); err != nil || o.OrgID != tOrg2 || o.APIURL != "http://127.0.0.1:9" {
		t.Fatalf("cli fallback: %v %s %s", err, o.OrgID, o.APIURL)
	}
	// An invalid org fails invalid_argument before any source is consulted.
	if _, err = resolve(t, Options{OrgID: "nope"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("bad org: %v", err)
	}
}

func TestCLICachedEdgeWireTokenReused(t *testing.T) {
	dir := credEnv(t)
	f := newFakeAPI(t)
	ew := map[string]any{"api": f.URL + "/", "org": tOrg, "token": tCachedE, "id": "cli1", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)}
	other := map[string]any{"api": f.URL, "org": tOrg2, "token": "admrl_ew_otherorg", "id": "cli2", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)}
	writeCLI(t, dir, f.URL, tOrg, time.Now().Add(time.Hour), other, ew)
	c := NewClient(ClientOptions{})
	o, err := resolve(t, Options{})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := c.token(context.Background(), o, false)
	if err != nil || tok.Token != tCachedE {
		t.Fatalf("cached token not used: %v", err)
	}
	if _, n := f.counts(); n != 0 {
		t.Fatalf("exchanged %d times", n)
	}
	c.Close()
	if len(f.revoked) != 0 {
		t.Fatal("revoked a CLI-cached token")
	}
	// A cached token with under 5 minutes left is not used: the login token is exchanged.
	ew["expires_at"] = time.Now().Add(4 * time.Minute).Format(time.RFC3339)
	writeCLI(t, dir, f.URL, tOrg, time.Now().Add(time.Hour), ew)
	c = NewClient(ClientOptions{})
	defer c.Close()
	o, _ = resolve(t, Options{})
	if tok, err = c.token(context.Background(), o, false); err != nil || tok.Token != "admrl_ew_minted1" || f.exchanges[0] != tCLITok {
		t.Fatalf("short cached token: %v", err)
	}
}

func TestServiceAccountJWTCacheAndRefresh(t *testing.T) {
	credEnv(t)
	f := newFakeAPI(t)
	f.jwtTTL = 4 * time.Minute // under the 5 minute reuse threshold
	c := NewClient(ClientOptions{})
	defer c.Close()
	o, err := resolve(t, Options{Credential: keyJSON(f.URL, tOrg, "saci_c")})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err = c.token(ctx, o, false); err != nil {
		t.Fatal(err)
	}
	if _, err = c.token(ctx, o, true); err != nil {
		t.Fatal(err)
	}
	if j, _ := f.counts(); j != 2 {
		t.Fatalf("short JWT not refreshed: %d mints", j)
	}
	f.mu.Lock()
	f.jwtTTL = time.Hour
	f.mu.Unlock()
	for i := 0; i < 3; i++ {
		if _, err = c.token(ctx, o, true); err != nil {
			t.Fatal(err)
		}
	}
	if j, n := f.counts(); j != 3 || n != 5 {
		t.Fatalf("JWT not cached: %d mints %d exchanges", j, n)
	}
	if f.ttls[0] != exchangeTTL || !strings.HasPrefix(f.exchanges[0], "eyJ.") {
		t.Fatalf("exchange request ttl %v", f.ttls[0])
	}
}

func TestExchange401RefreshesJWTOnce(t *testing.T) {
	credEnv(t)
	f := newFakeAPI(t)
	c := NewClient(ClientOptions{})
	defer c.Close()
	o, _ := resolve(t, Options{Credential: keyJSON(f.URL, tOrg, "saci_r")})
	ctx := context.Background()
	if _, err := c.token(ctx, o, false); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.reject["eyJ.jwt1.saci_r"] = true // the cached JWT was revoked server-side
	f.mu.Unlock()
	if _, err := c.token(ctx, o, true); err != nil {
		t.Fatal(err)
	}
	if j, n := f.counts(); j != 2 || n != 2 {
		t.Fatalf("mints %d exchanges %d", j, n)
	}
	// A freshly minted JWT that is rejected is not retried again.
	f.mu.Lock()
	f.reject["eyJ.jwt2.saci_r"], f.reject["eyJ.jwt3.saci_r"] = true, true
	f.mu.Unlock()
	_, err := c.token(ctx, o, true)
	noSecrets(t, err)
	if !errors.Is(err, ErrNotAuthenticated) {
		t.Fatal(err)
	}
	if j, _ := f.counts(); j != 3 {
		t.Fatalf("mints %d, want exactly one refresh", j)
	}
	// A rejected key maps to not_authenticated with a reason.
	f.mu.Lock()
	f.badClient = true
	f.mu.Unlock()
	c2 := NewClient(ClientOptions{})
	defer c2.Close()
	_, err = c2.token(ctx, o, false)
	noSecrets(t, err)
	if !errors.Is(err, ErrNotAuthenticated) || !strings.Contains(err.Error(), "service account key was rejected") {
		t.Fatalf("invalid_client: %v", err)
	}
}

func TestConcurrentOpensMintOnce(t *testing.T) {
	credEnv(t)
	clearTrustEnv(t)
	f := newFakeAPI(t)
	c := NewClient(ClientOptions{})
	defer c.Close()
	o := Options{DeviceID: tDev, Service: "web", Credential: keyJSON(f.URL, tOrg, "saci_cc"), PathPolicy: RelayOnly}
	var wg sync.WaitGroup
	var failed atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Open(context.Background(), o); err != nil {
				noSecrets(t, err)
				failed.Add(1)
			}
		}()
	}
	wg.Wait()
	if j, n := f.counts(); j != 1 || n != 1 || failed.Load() != 8 {
		t.Fatalf("mints %d exchanges %d failed %d", j, n, failed.Load())
	}
}

func TestCloseRevokesMintedOnly(t *testing.T) {
	credEnv(t)
	f := newFakeAPI(t)
	c := NewClient(ClientOptions{})
	ctx := context.Background()
	sa, _ := resolve(t, Options{Credential: keyJSON(f.URL, tOrg, "saci_v")})
	cli, _ := resolve(t, Options{Credential: "admrl_cli_other", OrgID: tOrg, APIURL: f.URL})
	ew, _ := resolve(t, Options{Credential: "admrl_ew_callerowned", OrgID: tOrg, APIURL: f.URL})
	for _, o := range []Options{sa, cli, ew} {
		if _, err := c.token(ctx, o, false); err != nil {
			t.Fatal(err)
		}
	}
	// An expired minted token is dropped from the revoke list.
	c.mu.Lock()
	c.minted["expired"] = minted{api: f.URL, org: tOrg, cred: cli.cred, expires: time.Now().Add(-time.Second)}
	c.mu.Unlock()
	c.Close()
	c.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	got := strings.Join(f.revoked, ",")
	if len(f.revoked) != 2 || !strings.Contains(got, "tok1") || !strings.Contains(got, "tok2") {
		t.Fatalf("revoked %q", got)
	}
	for i, id := range f.revoked {
		want := "admrl_cli_other"
		if id == "tok1" {
			want = "eyJ.jwt1.saci_v"
		}
		if f.revBearer[i] != want {
			t.Fatalf("revocation of %s used the wrong parent credential", id)
		}
	}
}

func TestCloseRevocationBounded(t *testing.T) {
	credEnv(t)
	f := newFakeAPI(t)
	c := NewClient(ClientOptions{})
	o, _ := resolve(t, Options{Credential: "admrl_cli_slow", OrgID: tOrg, APIURL: f.URL})
	for i := 0; i < 3; i++ {
		if _, err := c.token(context.Background(), o, true); err != nil {
			t.Fatal(err)
		}
	}
	f.mu.Lock()
	f.revokeWait = 4 * time.Second
	f.mu.Unlock()
	start := time.Now()
	c.Close()
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("Close took %v", d)
	}
}
