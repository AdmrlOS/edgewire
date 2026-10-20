package session

import "testing"

func TestReliability543NonPowerOfTwoWindowWrap(t *testing.T) {
	w := newDeadlineWindow(257)
	w.base = 0xffffff80
	for i := uint32(0); i < w.size; i++ {
		if !w.receive(w.base+i, w.base) {
			t.Fatalf("valid id %08x collides at offset %d", w.base+i, i)
		}
	}
	if got := w.ack().Cum; got != w.base+w.size {
		t.Fatalf("cum %08x", got)
	}
	// Shift the ring without losing survivors or retaining evicted slots.
	low := w.base + 100
	if !w.receive(low+200, low) {
		t.Fatal("new slot after low advance")
	}
	if w.receive(low, low) {
		t.Fatal("surviving bit lost")
	}
	if w.receive(low-1, low) {
		t.Fatal("stale id accepted")
	}
}
func TestReliability543MostRecent16Ranges(t *testing.T) {
	w := newDeadlineWindow(256)
	for id := uint32(2); id <= 40; id += 2 {
		if !w.receive(id, 0) {
			t.Fatal(id)
		}
	}
	a := w.ack()
	if a.Cum != 0 || len(a.Ranges) != 16 || a.Ranges[0].Start != 10 || a.Ranges[15].Start != 40 {
		t.Fatalf("%+v", a)
	}
}
