package session

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestReliability541DeadlineFrames(t *testing.T) {
	data := deadlineData{ID: 5, Low: 3, Body: []byte("ab")}
	if got := hex.EncodeToString(append(appendVarint(nil, 37), data.appendTo(nil)...)); got != "250200000005000000036162" {
		t.Fatal(got)
	}
	got, err := parseDeadlineData(data.appendTo(nil))
	if err != nil || got.ID != data.ID || got.Low != data.Low || !bytes.Equal(got.Body, data.Body) {
		t.Fatalf("%+v %v", got, err)
	}
	ack := deadlineAck{Cum: 5, Ranges: []deadlineRange{{2, 3}}}
	b, err := ack.appendTo(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(append(appendVarint(nil, 37), b...)); got != "250300000005010203" {
		t.Fatal(got)
	}
	a, err := parseDeadlineAck(b, 4096)
	if err != nil || !a.covers(7) || !a.covers(9) || a.covers(5) || a.covers(6) || a.covers(10) || !a.covers(4) {
		t.Fatalf("%+v %v", a, err)
	}
	for _, b := range [][]byte{{}, {2}, {3, 0, 0, 0, 0, 17}, {3, 0, 0, 0, 0, 1, 0, 1}, {3, 0, 0, 0, 0, 1, 1, 0}, {3, 0, 0, 0, 0, 1, 1, 1, 0}, {3, 0, 0, 0, 0, 2, 1, 3, 2, 1}} {
		if _, err := parseDeadlineAck(b, 4096); err == nil {
			t.Fatalf("accepted %x", b)
		}
	}
}

func TestReliability543DeadlineWindow(t *testing.T) {
	w := newDeadlineWindow(256)
	if !w.receive(2, 0) || w.receive(2, 0) || w.receive(256, 0) {
		t.Fatal("duplicate/window violation")
	}
	a := w.ack()
	if a.Cum != 0 || len(a.Ranges) != 1 || a.Ranges[0] != (deadlineRange{2, 1}) {
		t.Fatalf("%+v", a)
	}
	if !w.receive(0, 0) || !w.receive(1, 0) || w.ack().Cum != 3 {
		t.Fatal("cumulative ack")
	}
	if !w.receive(257, 3) || w.receive(2, 3) || w.receive(259, 3) {
		t.Fatal("low advance")
	}
	// Modulo 2^32 ordering, including a window spanning zero.
	w.base = 0xfffffffe
	clear(w.bits)
	if !w.receive(0xfffffffe, 0xfffffffe) || !w.receive(0, 0xfffffffe) || w.receive(0xfffffffd, 0xfffffffe) {
		t.Fatal("wrap")
	}
	a = w.ack()
	if a.Cum != 0xffffffff || !a.covers(0) || !a.covers(0xfffffffe) || a.covers(0xffffffff) {
		t.Fatalf("wrap ack %+v", a)
	}
}
