package session

import (
	"encoding/binary"
	"reflect"
	"testing"
	"testing/synctest"
	"time"
)

func fec2(kind byte, group uint32, index, k byte, body string) []byte {
	b := binary.BigEndian.AppendUint32([]byte{kind}, group)
	return append(append(b, index, k), []byte(body)...)
}

func TestLossyReceiverVariableGroups(t *testing.T) {
	var got []string
	r := newFECRx(2, xorCoder{}, time.Second, func(b []byte) { got = append(got, string(b)) }, func() {}, func(int) {})
	defer r.close()
	r.frame(fec2(0, 0, 0, 0, "a"))
	r.frame(fec2(0, 1, 1, 2, "c"))
	r.frame(fec2(0, 1, 0, 2, "b"))
	r.frame(fec2(0, 2, 2, 3, "f"))
	r.frame(fec2(0, 2, 0, 3, "d"))
	r.frame(fec2(0, 2, 1, 2, "wrong k"))
	r.frame(fec2(0, 2, 1, 3, "e"))
	r.frame(fec2(0, 0, 0, 0, "late"))
	if !reflect.DeepEqual(got, []string{"a", "b", "c", "d", "e", "f"}) {
		t.Fatalf("got %q", got)
	}
}

func TestLossyGapDeadlineFromFirstEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var got []string
		lost := 0
		r := newFECRx(4, xorCoder{}, 20*time.Millisecond, func(b []byte) { got = append(got, string(b)) }, func() {}, func(n int) { lost += n })
		defer r.close()
		r.frame(fec2(0, 0, 3, 4, "d"))
		time.Sleep(19 * time.Millisecond)
		synctest.Wait()
		r.mu.Lock()
		if len(got) != 0 {
			t.Fatal("premature delivery")
		}
		r.mu.Unlock()
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if !reflect.DeepEqual(got, []string{"d"}) || lost != 3 {
			t.Fatalf("got=%q lost=%d", got, lost)
		}
	})
}

func TestLossyUnknownGroupCountsOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lost := 0
		r := newFECRx(4, xorCoder{}, 20*time.Millisecond, func([]byte) {}, func() {}, func(n int) { lost += n })
		defer r.close()
		r.frame(fec2(0, 1, 0, 0, "a"))
		time.Sleep(20 * time.Millisecond)
		synctest.Wait()
		if lost != 1 {
			t.Fatalf("lost=%d want=1", lost)
		}
	})
}
