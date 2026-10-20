package edgewire

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestControlPlaneTypedErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
		want   error
		retry  bool
	}{
		{403, "edgewire_not_entitled", ErrNotEntitled, false},
		{504, "device_unreachable", ErrDeviceOffline, true},
	} {
		t.Run(tc.code, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer credential" || r.Header.Get("X-Organization-ID") != "org" {
					t.Error("missing contract headers")
				}
				w.WriteHeader(tc.status)
				w.Write([]byte(`{"code":1,"data":{"error_code":"` + tc.code + `"}}`))
			}))
			defer s.Close()
			a := apiClient{http: s.Client()}
			err := a.call(context.Background(), http.MethodPost, s.URL, "credential", "org", nil, nil)
			if !errors.Is(err, tc.want) || IsRetryable(err) != tc.retry {
				t.Fatalf("got %v, retry=%v", err, IsRetryable(err))
			}
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("not typed: %T", err)
			}
		})
	}
}
