package session

import "testing"

func TestCappedGateRejectsLateDelivery(t *testing.T) {
	if err := cappedDeliveryError(100, 100, 1, false, 0); err == nil {
		t.Fatal("late delivery accepted")
	}
	if err := cappedDeliveryError(100, 99, 0, false, 0); err == nil {
		t.Fatal("source-only loss accepted")
	}
	if err := cappedDeliveryError(100, 0, 0, true, 1); err == nil {
		t.Fatal("starved deadline flow accepted")
	}
	if err := cappedDeliveryError(100, 100, 0, false, 0); err != nil {
		t.Fatal(err)
	}
}
