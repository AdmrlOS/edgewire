package session

import (
	"context"
	"encoding/binary"
	"reflect"
	"testing"
	"testing/synctest"
	"time"
)

// Future groups and recovered sources must not wait for an unrelated gap.
func TestLossyUnorderedDeliversSourcesAndRepairsImmediately(t *testing.T) {
	c, _ := newCauchy(2, 1)
	var got []string
	r := newFECRx(2, c, time.Hour, func(p []byte) { got = append(got, string(p)) }, func() {}, func(int) {})
	defer r.close()
	r.unordered = true
	frame := func(g uint32, kind, index byte, body []byte) []byte {
		b := []byte{kind, byte(g >> 24), byte(g >> 16), byte(g >> 8), byte(g), index, 2, 1}
		return append(b, body...)
	}
	r.frame(frame(1, 0, 1, []byte("b")))
	if !reflect.DeepEqual(got, []string{"b"}) {
		t.Fatalf("source held behind gap: %v", got)
	}
	parity, _ := c.Encode([][]byte{shard([]byte("a")), shard([]byte("b"))})
	r.frame(frame(1, 1, 0, parity[0]))
	if !reflect.DeepEqual(got, []string{"b", "a"}) {
		t.Fatalf("repair held behind gap: %v", got)
	}
	r.frame(frame(1, 0, 1, []byte("b")))
	r.frame(frame(1, 0, 0, []byte("a")))
	r.frame(frame(0, 0, 0, []byte("old")))
	if !reflect.DeepEqual(got, []string{"b", "a", "old"}) {
		t.Fatalf("duplicate delivery: %v", got)
	}
}

func TestLossyUnorderedRLCSource(t *testing.T) {
	var got []string
	r := newFECRx(2, rlcCoder{}, time.Hour, func(p []byte) { got = append(got, string(p)) }, func() {}, func(int) {})
	defer r.close()
	r.unordered = true
	b := binary.BigEndian.AppendUint32([]byte{0}, 1)
	r.frame(append(b, []byte("next")...))
	r.frame(append(b, []byte("next")...))
	if !reflect.DeepEqual(got, []string{"next"}) {
		t.Fatalf("RLC immediate delivery %v", got)
	}
}

func TestLossyUnorderedNegotiated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := mustPair(t, pairOpts{})
		defer p.cli.Close(OK, "")
		defer p.dev.Close(OK, "")
		accepted := make(chan Flow, 1)
		go func() {
			req, err := p.dev.AcceptFlow(context.Background())
			if err != nil {
				return
			}
			f, err := req.Accept()
			if err == nil {
				accepted <- f
			}
		}()
		f, err := p.cli.OpenFlow(context.Background(), "udp", WithLossyUnordered(10000, 300*time.Millisecond, 1000000, "cauchy"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		peer := <-accepted
		defer peer.Close()
		if !f.(*flow).rx.unordered || !peer.(*flow).rx.unordered {
			t.Fatal("unordered not enabled at both endpoints")
		}
	})
}
