package session

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Run EW_UPDATE_DEADLINE_VECTORS=1 go test ./internal/session -run TestReliability11Vectors
// to regenerate using the same encoders as the transport implementation.
func TestReliability11Vectors(t *testing.T) {
	type vector struct {
		Name string `json:"name"`
		Spec string `json:"spec"`
		Hex  string `json:"hex"`
	}
	cases := []vector{}
	add := func(name, spec string, b []byte) { cases = append(cases, vector{name, spec, hex.EncodeToString(b)}) }
	frame := func(v any) []byte {
		var b bytes.Buffer
		if err := WriteFrame(&b, v); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	add("flow_open_deadline", "wire.md 8.1", frame(Msg{T: MsgFlowOpen, FlowOpen: &FlowOpen{FlowID: 37, Target: "telemetry", Rel: RelDeadline, DlMs: 150, DlTr: "auto", DlWin: 4096}}))
	add("flow_result_deadline", "wire.md 8.1", frame(Msg{T: MsgFlowResult, FlowResult: &FlowResult{FlowID: 37, OK: true, Rel: RelDeadline, DlTr: "auto", DlWin: 4096}}))
	add("deadline_uni_37_ab", "wire.md 7.4", append(appendVarint(appendVarint(nil, 1), 37), []byte("ab")...))
	for _, d := range []struct {
		name string
		data deadlineData
	}{
		{"dl_data_37_5_low3", deadlineData{5, 3, []byte("ab")}},
		{"dl_data_37_empty", deadlineData{0, 0, nil}},
		{"dl_data_37_wrap", deadlineData{0, 0xffffffff, []byte("ab")}},
	} {
		b := d.data.appendTo(nil)
		parsed, err := parseDeadlineData(b)
		if err != nil || parsed.ID != d.data.ID || parsed.Low != d.data.Low || !bytes.Equal(parsed.Body, d.data.Body) {
			t.Fatalf("%s: %+v %v", d.name, parsed, err)
		}
		add(d.name, "reliability.md 5.4.1", append(appendVarint(nil, 37), b...))
	}
	for _, v := range []struct {
		name string
		ack  deadlineAck
	}{
		{"dl_ack_37_cum5_r2_3", deadlineAck{5, []deadlineRange{{2, 3}}}},
		{"dl_ack_37_cum10", deadlineAck{Cum: 10}},
		{"dl_ack_37_wrap", deadlineAck{0xffffffff, []deadlineRange{{1, 2}}}},
	} {
		b, err := v.ack.appendTo(nil)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parseDeadlineAck(b, 4096)
		if err != nil {
			t.Fatal(err)
		}
		again, err := parsed.appendTo(nil)
		if err != nil || !bytes.Equal(again, b) {
			t.Fatal("ack round trip")
		}
		add(v.name, "reliability.md 5.4.1", append(appendVarint(nil, 37), b...))
	}
	add("kick", "wire.md 8.2", []byte{0})
	wantByName := map[string]string{"deadline_uni_37_ab": "01256162", "dl_data_37_5_low3": "250200000005000000036162", "dl_ack_37_cum5_r2_3": "250300000005010203", "dl_ack_37_cum10": "25030000000a00", "kick": "00"}
	for _, v := range cases {
		if want, ok := wantByName[v.Name]; ok && want != v.Hex {
			t.Fatalf("CASES.md %s: got %s want %s", v.Name, v.Hex, want)
		}
	}
	doc := struct {
		Version string   `json:"version"`
		Cases   []vector `json:"cases"`
	}{"3.0", cases}
	got, err := json.MarshalIndent(doc, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	path := filepath.Join("..", "..", "spec", "vectors", "reliability.json")
	if os.Getenv("EW_UPDATE_DEADLINE_VECTORS") == "1" {
		if err := os.WriteFile(path, got, 0644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("reliability vectors differ; regenerate only for intentional wire changes")
	}
}
