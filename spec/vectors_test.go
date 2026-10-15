// Package spec_test pins the wire format. vectors.json is the contract other
// language ports test against; regenerate with `go test ./spec -update` only
// when the wire format intentionally changes.
package spec_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/backend"
	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
	"github.com/AdmrlOS/edgewire/meter"
	"github.com/AdmrlOS/edgewire/session"
	"github.com/AdmrlOS/edgewire/signal"
)

var update = flag.Bool("update", false, "rewrite vectors.json")

func h(b []byte) string { return hex.EncodeToString(b) }
func sum(b []byte) string {
	s := sha256.Sum256(b)
	return h(s[:])
}

func key(ed, ml byte) *identity.Keypair {
	k, err := identity.FromSeeds(bytes.Repeat([]byte{ed}, 32), bytes.Repeat([]byte{ml}, 32))
	if err != nil {
		panic(err)
	}
	return k
}

func frame(v any) []byte {
	var b bytes.Buffer
	if err := session.WriteFrame(&b, v); err != nil {
		panic(err)
	}
	return b.Bytes()
}

func build() map[string]any {
	issuer, client, device := key(0x11, 0x12), key(0x21, 0x22), key(0x31, 0x32)
	iss := grant.NewIssuer(issuer)
	g := &grant.Grant{
		V: grant.VersionApplication, Application: grant.ApplicationWorkloadForward, SID: "ew_00112233445566778899", Org: "11111111-1111-4111-8111-111111111111", Dev: "22222222-2222-4222-8222-222222222222",
		Principal: "user:alice", Scope: grant.ScopeStandard, ClientPub: client.Public(), DevicePub: device.Public(),
		Targets: []string{"http", "telemetry"}, Paths: grant.Paths{},
		ICEServers: []grant.ICEServer{{URLs: []string{"stun:stun.example:3478"}}},
		Preset:     grant.PresetDefault, Limits: grant.Limits{Mbps: 100, Streams: 256}, NBF: 1800000000, EXP: 1800000900,
	}
	sg, err := iss.Sign(g)
	if err != nil {
		panic(err)
	}
	sgb, _ := grant.Marshal(sg)

	spkiLocal, spkiPeer := bytes.Repeat([]byte{0x41}, 44), bytes.Repeat([]byte{0x42}, 44)
	exp := make([]byte, 64)
	for i := range exp {
		exp[i] = byte(i)
	}
	in := identity.AuthInput{Role: identity.RoleDevice, SID: g.SID, Grant: sg.Grant, LocalSPKI: spkiLocal, PeerSPKI: spkiPeer, Exporter: exp}
	msg, _ := in.Bytes()
	auth, _ := identity.BuildAuth(device, in)

	user, cred := backend.TURNCredentials([]byte("secret"), g.SID, time.Unix(1800000900+300, 0))
	rec := meter.UsageRecord{SID: g.SID, Org: g.Org, Dev: g.Dev, Seq: 3, WindowStart: 1800000060, WindowEnd: 1800000120,
		Bytes: []meter.Count{{Kind: "direct", Dir: "tx", N: 1000}, {Kind: "nats", Dir: "rx", N: 7}}, Final: true}
	usageMsg, _ := rec.SigningBytes()
	if err := meter.Sign(device, &rec); err != nil {
		panic(err)
	}
	ping := frame(session.Msg{T: session.MsgPing, Seq: 7})
	return map[string]any{
		"seeds": map[string]string{
			"issuer_ed25519": h(bytes.Repeat([]byte{0x11}, 32)), "issuer_mldsa65": h(bytes.Repeat([]byte{0x12}, 32)),
			"client_ed25519": h(bytes.Repeat([]byte{0x21}, 32)), "client_mldsa65": h(bytes.Repeat([]byte{0x22}, 32)),
			"device_ed25519": h(bytes.Repeat([]byte{0x31}, 32)), "device_mldsa65": h(bytes.Repeat([]byte{0x32}, 32)),
		},
		"public": map[string]string{
			"issuer_ed25519": h(issuer.Public().Ed25519), "issuer_mldsa65_sha256": sum(issuer.Public().MLDSA65),
			"client_ed25519": h(client.Public().Ed25519), "client_mldsa65_sha256": sum(client.Public().MLDSA65),
			"device_ed25519": h(device.Public().Ed25519), "device_mldsa65_sha256": sum(device.Public().MLDSA65),
			"mldsa65_public_len": "1952",
		},
		"grant": map[string]string{
			"kid": sg.KID, "grant_cbor": h(sg.Grant), "grant_cbor_sha256": sum(sg.Grant), "grant_cbor_len": itoa(len(sg.Grant)),
			"signed_message_prefix": h([]byte(grant.Domain)),
			"sig_ed25519":           h(sg.SigEd), "sig_mldsa65_sha256": sum(sg.SigMLDSA), "sig_mldsa65_len": itoa(len(sg.SigMLDSA)),
			"signed_grant_cbor_sha256": sum(sgb),
		},
		"auth": map[string]string{
			"role": string(in.Role), "sid": in.SID,
			"local_spki": h(spkiLocal), "peer_spki": h(spkiPeer), "exporter": h(exp),
			"message": h(msg), "message_sha256": sum(msg),
			"sig_ed25519": h(auth.Ed25519), "sig_mldsa65_sha256": sum(auth.MLDSA65), "sig_mldsa65_len": itoa(len(auth.MLDSA65)),
		},
		"frames": map[string]string{
			"signal_restart_cbor":  h(must(grant.Marshal(signal.Frame{T: signal.TRestart, G: 1, Ufrag: "abcd", Pwd: "0123456789012345678901"}))),
			"signal_pkt_cbor":      h(must(grant.Marshal(signal.Frame{T: signal.TPkt, Pkt: []byte{1, 2, 3}}))),
			"control_ping":         h(ping),
			"stream_open":          h(frame(session.StreamOpen{Target: "http"})),
			"stream_result_ok":     h(frame(session.StreamResult{OK: true})),
			"stream_result_denied": h(frame(session.StreamResult{Code: session.TargetDenied})),
			"flow_open":            h(frame(session.Msg{T: session.MsgFlowOpen, FlowOpen: &session.FlowOpen{FlowID: 1, Target: "telemetry"}})),
			"datagram_flow_37":     h(append(session.AppendVarint(nil, 37), []byte("payload")...)),
			"stream_open_high":     h(frame(session.StreamOpen{Target: "http", Prio: 3})),
			"flow_open_fec":        h(frame(session.Msg{T: session.MsgFlowOpen, FlowOpen: &session.FlowOpen{FlowID: 1, Target: "telemetry", Prio: 4, FEC: &session.FECSpec{K: 2}}})),
			"flow_result_fec":      h(frame(session.Msg{T: session.MsgFlowResult, FlowResult: &session.FlowResult{FlowID: 1, OK: true, FEC: &session.FECSpec{K: 2}}})),
			"datagram_fec_data":    h(fecData(37, 7, 1, []byte("cd"))),
			"datagram_fec_parity":  h(fecParity(37, 7, []byte("ab"), []byte("cd"))),
			"varint_15293":         h(session.AppendVarint(nil, 15293)),
			"varint_494878333":     h(session.AppendVarint(nil, 494878333)),
		},
		"usage": map[string]string{
			"domain": meter.Domain, "message": h(usageMsg), "message_sha256": sum(usageMsg),
			"sig_ed25519": h(rec.Sig.Ed25519), "sig_mldsa65_sha256": sum(rec.Sig.MLDSA65), "sig_mldsa65_len": itoa(len(rec.Sig.MLDSA65)),
		},
		"turn": map[string]string{"secret": "secret", "username": user, "credential": cred},
	}
}

// fecData and fecParity build the section 8a datagrams independently of the
// implementation, from the written format.
func fecData(flow, group uint64, idx byte, p []byte) []byte {
	b := session.AppendVarint(nil, flow)
	b = append(b, 0x00, byte(group>>24), byte(group>>16), byte(group>>8), byte(group), idx)
	return append(b, p...)
}

func fecParity(flow, group uint64, payloads ...[]byte) []byte {
	size := 0
	for _, p := range payloads {
		size = max(size, 2+len(p))
	}
	par := make([]byte, size)
	for _, p := range payloads {
		sh := append([]byte{byte(len(p) >> 8), byte(len(p))}, p...)
		for i, c := range sh {
			par[i] ^= c
		}
	}
	b := session.AppendVarint(nil, flow)
	b = append(b, 0x01, byte(group>>24), byte(group>>16), byte(group>>8), byte(group), 0)
	return append(b, par...)
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestVectors(t *testing.T) {
	got, err := json.MarshalIndent(build(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *update {
		if err := os.WriteFile("vectors.json", got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile("vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("wire format drifted from spec/vectors.json (run with -update only if intentional)")
	}
	// The pinned signatures must verify with an independent code path.
	var v struct {
		Grant map[string]string `json:"grant"`
	}
	json.Unmarshal(want, &v)
	issuer := key(0x11, 0x12)
	grantBytes, _ := hex.DecodeString(v.Grant["grant_cbor"])
	sigEd, _ := hex.DecodeString(v.Grant["sig_ed25519"])
	msg := append([]byte(grant.Domain), grantBytes...)
	sig, _ := issuer.Sign(msg)
	if !bytes.Equal(sig.Ed25519, sigEd) {
		t.Fatal("pinned ed25519 signature does not match")
	}
}
