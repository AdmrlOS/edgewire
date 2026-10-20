package session

import (
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/path"
	"reflect"
	"testing"
)

// Customer sessions cannot opt into the private rescue successor or ICE policy.
func TestCustomerPolicyHasNoRescueOverrides(t *testing.T) {
	for _, f := range []string{"Params", "Tracker", "DecodeRenew"} {
		if _, ok := reflect.TypeOf(Config{}).FieldByName(f); ok {
			t.Errorf("session Config exposes %s", f)
		}
	}
	if _, ok := reflect.TypeOf(grant.Tracker{}).FieldByName("RenewalOnly"); ok {
		t.Error("customer tracker exposes rescue revision bypass")
	}
	for _, f := range []string{"OnFailed", "DisconnectedTimeout", "FailedTimeout"} {
		if _, ok := reflect.TypeOf(path.ICEConfig{}).FieldByName(f); ok {
			t.Errorf("customer ICE config exposes %s", f)
		}
	}
}
