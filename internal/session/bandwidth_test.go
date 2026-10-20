package session

import (
	"testing"
	"time"
)

type fakeBandwidth int64

func (f fakeBandwidth) AvailableBandwidth() (int64, bool) { return int64(f), true }
func TestBandwidthAdmissionReservesQueuedBytes(t *testing.T) {
	q := deadlineSendQueue{queuedBytes: 100}
	if q.bandwidthAllows(fakeBandwidth(1000), 100, time.Second/10) {
		t.Fatal("admitted above remaining lifetime capacity")
	}
	if !q.bandwidthAllows(fakeBandwidth(2000), 100, time.Second/10) {
		t.Fatal("rejected exact capacity")
	}
	c := newLossyControl(FlowOpen{OvhPPM: 1000000})
	c.bandwidth = fakeBandwidth(1000)
	c.interval = 10 * time.Millisecond
	c.recordData(100)
	if c.allowParity(50) {
		t.Fatal("parity ignores source offered rate above available bandwidth")
	}
}
