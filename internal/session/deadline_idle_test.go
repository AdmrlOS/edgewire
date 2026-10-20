package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestReliability52AutoIdleHysteresis(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var a deadlineAuto
		for i := 0; i < 500; i++ {
			a.choose(time.Now(), 100, 1100)
		}
		time.Sleep(3 * time.Second)
		if got := a.choose(time.Now(), 100, 1100); got != "stream" {
			t.Fatalf("after idle: %s", got)
		}
	})
}
