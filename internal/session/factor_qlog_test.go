package session

import (
	"bytes"
	"github.com/AdmrlOS/quic-go/qlog"
	"io"
	"os"
	"strings"
	"testing"
)

func TestFactorTraceRecordsFlowControlOnly(t *testing.T) {
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	rec := &factorRecorder{}
	rec.RecordEvent(qlog.PacketSent{Frames: []qlog.Frame{{Frame: &qlog.PingFrame{}}}})
	rec.RecordEvent(qlog.PacketSent{Frames: []qlog.Frame{{Frame: &qlog.DataBlockedFrame{MaximumData: 123}}}})
	w.Close()
	os.Stderr = old
	var b bytes.Buffer
	io.Copy(&b, r)
	r.Close()
	if !strings.Contains(b.String(), "data_blocked") || strings.Count(b.String(), "FACTOR_FC") != 1 {
		t.Fatal(b.String())
	}
}
