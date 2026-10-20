package edgewire

import (
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
)

func TestCustomLivenessValidation(t *testing.T) {
	for _, bounds := range []grant.Liveness{grant.LivenessFast, {ICEKeepaliveMs: 100}} {
		_, err := defaults(Options{DeviceID: "11111111-1111-4111-8111-111111111111", OrgID: "22222222-2222-4222-8222-222222222222", Service: "web", Credential: "test", CustomLiveness: bounds})
		if (err == nil) != (bounds == grant.LivenessFast) {
			t.Fatalf("bounds %+v: %v", bounds, err)
		}
	}
}

func TestPoolIdleDefaults(t *testing.T) {
	for _, tc := range []struct{ in, want time.Duration }{{0, 30 * time.Second}, {-1, -1}, {time.Second, time.Second}} {
		o, err := defaults(Options{DeviceID: "11111111-1111-4111-8111-111111111111", OrgID: "22222222-2222-4222-8222-222222222222", Service: "web", Credential: "test", PoolIdle: tc.in})
		if err != nil || o.PoolIdle != tc.want {
			t.Fatalf("idle %v: got %v %v, want %v", tc.in, o.PoolIdle, err, tc.want)
		}
	}
}
