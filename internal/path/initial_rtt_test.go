package path

import (
	"testing"
	"time"
)

type rttSource struct{ PathConn }

func (rttSource) InitialRTT() time.Duration { return 230 * time.Millisecond }

func TestInitialRTTPreservedByPolicyWrappers(t *testing.T) {
	var c PathConn = rttSource{}
	c = NewMeter(c)
	c = NewRate(c, 100)
	c = NewSendRate(c, 50)
	source, ok := c.(interface{ InitialRTT() time.Duration })
	if !ok || source.InitialRTT() != 230*time.Millisecond {
		t.Fatal("ICE RTT lost through policy wrappers")
	}
}
