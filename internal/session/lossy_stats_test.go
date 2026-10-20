package session

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestLossyWindowCountersRepairAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newFECRx(2, xorCoder{}, 20*time.Millisecond, func([]byte) {}, func() {}, func(int) {})
		defer r.close()
		tx := newFECTx(2, xorCoder{})
		var frames [][]byte
		for _, s := range []string{"ab", "cd"} {
			_ = tx.send(37, []byte(s), func(b []byte) error {
				_, n, _ := readVarint(b)
				frames = append(frames, append([]byte(nil), b[n:]...))
				return nil
			}, func() {})
		}
		r.frame(frames[1])
		r.frame(frames[1])
		r.frame(frames[2])
		if r.stats.Rx != 1 || r.stats.LostRaw != 1 || r.stats.LostFinal != 0 {
			t.Fatalf("repair stats=%+v", r.stats)
		}
		r.frame(fec2(0, 2, 0, 0, "future"))
		time.Sleep(20 * time.Millisecond)
		synctest.Wait()
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.stats.Rx != 2 || r.stats.LostRaw != 2 || r.stats.LostFinal != 1 {
			t.Fatalf("expiry stats=%+v", r.stats)
		}
	})
}

func TestLossyFeedbackSentAndConsumed(t *testing.T) {
	p := mustPair(t, pairOpts{})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() {
		r, e := p.dev.AcceptFlow(ctx)
		if e == nil {
			_, _ = r.Accept()
		}
	}()
	f, e := p.cli.OpenFlow(ctx, "udp", WithLossy(1000, 40*time.Millisecond, 500000))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = f.Send([]byte("feedback")); e != nil {
		t.Fatal(e)
	}
	for p.cli.flowReports.Load() == 0 {
		select {
		case <-ctx.Done():
			t.Fatal("no receiver report")
		case <-time.After(time.Millisecond):
		}
	}
	tx := f.(*flow).tx
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.control.zeroSince.IsZero() {
		t.Fatal("peer report not consumed")
	}
}
