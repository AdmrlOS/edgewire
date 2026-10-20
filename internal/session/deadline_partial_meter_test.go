package session

import (
	"io"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/accounting"
)

func TestDeadlinePartialStreamWriteMetered(t *testing.T) {
	p := mustPair(t, pairOpts{})
	pay := new(accounting.Counters)
	p.dev.cfg.Payload = pay
	f := p.dev.newFlow(1, "udp", Normal)
	defer f.shut()
	d := newDeadlineFlow(f, FlowOpen{DlMs: 50, DlTr: "stream", DlWin: 256})
	err := d.writePayload(deadlineMessage{body: []byte("partial"), until: time.Now().Add(time.Second)}, func([]byte) (int, error) { return 3, io.ErrUnexpectedEOF })
	if err != io.ErrUnexpectedEOF {
		t.Fatal(err)
	}
	if pay.Total(true) != 3 {
		t.Fatalf("partial payload tx=%d want 3", pay.Total(true))
	}
}
