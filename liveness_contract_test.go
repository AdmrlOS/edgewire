package edgewire_test

import (
	sdk "github.com/AdmrlOS/edgewire"
	"testing"
)

func TestRootLivenessBoundsAssignable(t *testing.T) {
	b := sdk.LivenessBounds{ICEKeepaliveMs: 1000, ICEDisconnectedMinMs: 2000, ICEDisconnectedMaxMs: 5000, RestartGraceMs: 10000}
	_ = sdk.Options{CustomLiveness: b}
}
