package edgewire

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestControlPlaneDoesNotNegotiateSpec(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, present := r.Header[http.CanonicalHeaderKey("X-EdgeWire-Spec")]; present {
			t.Error("obsolete spec header emitted")
		}
		if r.Header.Get("Authorization") != "Bearer credential" || r.Header.Get("X-Organization-ID") != "org" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("ordinary API headers lost")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	}))
	defer s.Close()
	var got struct {
		OK bool `json:"ok"`
	}
	if err := (apiClient{http: s.Client()}).call(context.Background(), http.MethodPost, s.URL, "credential", "org", nil, &got); err != nil || !got.OK {
		t.Fatalf("response: %+v, %v", got, err)
	}
}
