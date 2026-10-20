package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestReliability52AutoHysteresis(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var a deadlineAuto
		if a.choose(time.Now(), 100, 1100) != "stream" {
			t.Fatal("start")
		}
		for i := 0; i < 499; i++ {
			a.choose(time.Now(), 100, 1100)
		}
		if a.choose(time.Now(), 100, 1100) != "datagram" {
			t.Fatal("500/s")
		}
		if a.choose(time.Now(), 2000, 1100) != "stream" {
			t.Fatal("large")
		}
		time.Sleep(time.Second)
		if a.choose(time.Now(), 100, 1100) != "datagram" {
			t.Fatal("early switch")
		}
		time.Sleep(1999 * time.Millisecond)
		if a.choose(time.Now(), 100, 1100) != "datagram" {
			t.Fatal("early hysteresis")
		}
		time.Sleep(time.Millisecond)
		if a.choose(time.Now(), 100, 1100) != "stream" {
			t.Fatal("return to stream")
		}
	})
}
func TestReliability544RTO(t *testing.T) {
	if got := deadlineRTO(40*time.Millisecond, 2*time.Millisecond); got != 53*time.Millisecond {
		t.Fatal(got)
	}
	if got := deadlineRTO(40*time.Millisecond, time.Millisecond); got != 50*time.Millisecond {
		t.Fatal(got)
	}
}
func TestReliability51DeadlineBounds(t *testing.T) {
	for _, ms := range []uint32{0, 1, 9, 60001, 0xffffffff} {
		if validRelParams(FlowOpen{Rel: RelDeadline, DlMs: ms}) {
			t.Fatalf("accepted %d", ms)
		}
	}
	for _, ms := range []uint32{10, 50, 60000} {
		if !validRelParams(FlowOpen{Rel: RelDeadline, DlMs: ms}) {
			t.Fatalf("refused %d", ms)
		}
	}
}
