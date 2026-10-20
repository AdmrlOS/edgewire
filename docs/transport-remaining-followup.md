# Remaining transport work: local follow-up

## Implemented

- First-valid-pair observation event and device diagnostics timestamp, with
  current ICE generation and local observation time. Local-change targets now
  start at address usability, not link-UP; historical VM rows are not relabelled.
- Rescue SwitchConn preserves OOB and a single adapter-owned ReadBatch across
  direct -> packet relay -> direct. Signed/local token buckets and metering stay
  outside the switch. Deterministic dispatch plus real loopback ICE/relay tests
  pass under race. Initial ForceNATS handshake regression was reproduced and
  fixed by interrupting capability selection when the switch changes.
- Fork v0.64.0-admrl.3 (`e51d9b753eb68812e6831d9dfa2a019d20ead16c`)
  adds asynchronous PMTU revalidation and a conservative timeout blackhole
  fallback; path/first-valid events trigger revalidation. BBR now accepts MTU
  decreases and rescales packet-sized windows. No wire/API removal.
- Non-GSO Linux send queue drains already-ready packets through sendmmsg via
  x/net WriteBatch. Direct/switch/rate/meter adapters retain policy and selected
  tuples. GSO remains preferred; macOS remains individual sendmsg, not sendmmsg.

## What is actually tested

- Fork ordinary full suite exit0; root race suite exit0 with only the documented
  upstream allocation-test exclusion. Fork vet exit0. Linux Docker local non-GSO
  UDP/batch/reset tests count5 exit0. Mac real-OOB silent reduction and explicit
  1452 -> 1252 -> 1452 reset/progress tests race count5 exit0.
- EdgeWire vnet MTU1280, 32KiB Reliable round trips over a live session with
  injected direct/relay/direct/IP-generation events: race count5 exit0. This
  tests revalidation event wiring and minimum-size progress; vnet has no DF/OOB,
  so it is not proof of actual PMTU growth or a physical relay MTU transition.
- Real ICE SwitchConn direct/relay/direct packet/OOB preservation count20 exit0.
  Actual Linux GSO-active handover and new relay-to-direct acquisition from an
  initially basic session are NOT established. Initial socket capabilities are
  retained, not dynamically renegotiated.
- Fast failover a/b/s, five reps at zero/40ms RTT: 30/30 recovered, none died.
  Final-source batch includes the first-valid kick timing adjustment.

| Scenario | zero RTT median/max ms | RTT40 median/max ms |
|---|---:|---:|
|client change|328.154 / 346.359|415.271 / 419.635|
|device change|328.518 / 328.795|622.695 / 626.192|
|silent device change|1827.902 / 1828.528|2254.912 / 2274.460|

## Final local validation (1461a64)

Two sequential uncached `go test -race -count=1 ./...` suites: exit0/0.
`go vet ./... ./examples/...`: exit0. Combined FECOverLossyPath and
FECStartupProtection race count50: exit0 (61.661s). Gofmt/diff-check clean.
Initial full suites exposed the BBR shrink panic and a test reading the selected
pair event before its asynchronous callback completed. Both have retained RED
logs, focused regressions and fixes; the event test passed race count50 with
cpu1/4/12. No assertions or upstream allocation tests were silently disabled in
the EdgeWire full suites.

## Remaining acceptance

See [steady FEC follow-up](fec-steady-followup.md): measured overhead and residual
improve in low/mid-RTT burst cells after reserving repair horizon, but L=0.1% is
not met across the matrix. RTT300 remains packetization/controller limited and
GE5/300 worsened in the single-seed batch. No broad performance/fairness claim.

Artifacts: `~/.hermes/cache/scratch/ew-v3-remaining/`; fork handoff updated at
`~/.hermes/cache/scratch/qgo-fork/HANDOFF.md`. No device/WAN traffic, consumers,
production deployment, main update or library release tag.
