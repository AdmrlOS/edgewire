package edgewire

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/sigalg"
)

// Open through the public API against a device holding an ML-DSA-87 key:
// the issuer mints grant version 5, the SDK verifies it and the device's
// Auth version 2, and the session request advertises the grant versions.
func TestOpenMLDSA87Device(t *testing.T) {
	k := newChainKeys(t)
	b := newChainBackend(t, grant.NewIssuer(k.iss))
	dk, err := identity.GenerateAlg(sigalg.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	b.device = dk
	now := time.Now().Unix()
	b.cert = issuerCert(t, k.root, k.iss, grant.ScopeStandard, now-60, now+86400)
	var mu sync.Mutex
	var versions []json.RawMessage
	wrap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/v1/edgewire/sessions" {
			var req map[string]json.RawMessage
			_ = json.Unmarshal(body, &req)
			mu.Lock()
			versions = append(versions, req["versions"])
			mu.Unlock()
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		b.serve(w, r)
	}))
	t.Cleanup(wrap.Close)
	b.url = wrap.URL
	conn, _, err := b.open(t, rootFile(t, k.root), "web")
	if err != nil {
		t.Fatal(err)
	}
	echoOnce(t, conn)
	id := conn.Identity()
	fp := identity.Fingerprint(dk.Public())
	if !id.Verified || id.Device.PQ.Algorithm != sigalg.MLDSA87 || len(id.Device.PQ.Bytes) != 2592 || id.Device.MLDSA65.Algorithm != "" ||
		id.Device.SHA256 != hex.EncodeToString(fp[:]) {
		t.Fatalf("device identity %+v", id.Device.PQ.Algorithm)
	}
	// The client's own key stays ML-DSA-65 with its first-form hash.
	if id.Client.MLDSA65.Algorithm != sigalg.MLDSA65 || id.Client.PQ.Algorithm != sigalg.MLDSA65 || !bytes.Equal(id.Client.PQ.Bytes, id.Client.MLDSA65.Bytes) {
		t.Fatal("client identity")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(versions) == 0 || string(versions[0]) != "[3,5]" {
		t.Fatalf("session request versions %s", versions)
	}
}

// The backend's refusal of a client that does not advertise the device's
// grant version maps to its own error kind.
func TestClientUpgradeRequiredKind(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"code":409,"msg":"client upgrade required","data":{"error_code":"client_upgrade_required"}}`))
	}))
	t.Cleanup(srv.Close)
	k := newChainKeys(t)
	b := newChainBackend(t, grant.NewIssuer(k.iss))
	b.url = srv.URL
	_, _, err := b.open(t, rootFile(t, k.root), "web")
	if !errors.Is(err, ErrClientUpgradeRequired) || IsRetryable(err) {
		t.Fatalf("got %v", err)
	}
}
