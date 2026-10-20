# Transport integration evaluation

Current local follow-up: [remaining transport work](transport-remaining-followup.md).
Switch OOB, non-GSO sendmmsg and PMTU revalidation are implemented with scoped
local tests; real-QUIC steady FEC acceptance is still open. Historical gaps and
validation failures below describe their recorded source, not the current tree.

## Rate-cap / sender-state follow-up (`71458c8`; partial)

Direct ICE OOB now survives both signed and local rate wrappers. The adapter
uses the original token buckets for egress and ingress; batched reads charge
individual datagrams, and GSO sends pay the full super-packet byte count before
transmission. A new regression also caught the old oversized-packet branch
bypassing accumulated token debt. Signed/local real-UDP round trips and rate
assertions pass; this is capability preservation, not yet measured proof of
active ECN/GSO under a cap on Linux or across SwitchConn swaps.

Sender diagnostics split abandonment into expired_unsent and unconfirmed.
Datagrams mark transport handoff at packetization; streams conservatively mark
attempted writes because no per-message stream packetization hook exists.
Unconfirmed can include delivered data whose ACK missed D; it does not assert
wire transmission. DeadlineExpired remains a deprecated aggregate. Historical
message_expired rows cannot be split retrospectively. Spec section 5.5 and API
now explain this distinction; real-QUIC terminal partition tests pass.

Isolated, sequential host-local bulk runs, three fresh connections per mode,
same fork/Cubic control, delivered bytes including startup:

| Path | Raw median Mbit/s | EdgeWire median Mbit/s | EdgeWire/raw |
|---|---:|---:|---:|
| Mac loopback, 3 s | 2107.39 | 2038.61 | 96.7% |
| vnet RTT100, 20 s | 318.00 | 448.71 | 141.1% |

These measurements did not overlap validation suites. The favorable RTT100
median does not erase earlier unfavorable/noisy batches or prove WAN capacity.
Raw six-row batches: scratch ew-adaptive-finish/mac.jsonl and rtt100.jsonl.

Final source 71458c8: two sequential uncached full race suites exit0; vet exit0;
FEC race count=50 exit0; strict Normal/High capped matrix 12 cells, zero late;
Fast failover a/b/s x zero/real x five repetitions: 30 recovered, none died.
Logs and exit files: ~/.hermes/cache/scratch/ew-adaptive-finish/.

**Still incomplete:** SwitchConn OOB/direct-relay-direct validation, sendmmsg,
path-change PMTU reset and mid-session MTU-drop tests, ping-under-bulk,
64/256-byte Reliable/Deadline message rates, and Linux veth MTU1500/9000.
macOS has neither Linux UDP GSO nor sendmmsg; its current send fallback is one
sendmsg per datagram. No fork changes/tags, device traffic or deployment.
The JSON evidence update was blocked by tool approval; raw new evidence remains
in scratch, not in adaptive-transport-evidence.json.

Status: **integration implemented; release/performance gates NOT all passed**.
No production deployment, consumer source sync, main update or release tag.

## Root-cause follow-up (partial, source `55a50ae`)

- Loopback failures are service TCP failures, not evidence of ICE demux loss.
  Instrumenting the real service dial reproduced both `connect: connection reset
  by peer` (the host listener backlog is 128 versus 300 simultaneous dials) and
  `connect: can't assign requested address` during repetitions. Keep one real TCP
  echo and UDP echo, but stress the real QUIC/forwarder with 300 caller-owned
  `net.Pipe` services instead of consuming host ephemeral ports/TIME_WAIT.
  Baseline and instrumented race loops failed; fixed `-count=50 -cpu=1,4,12`
  passed (150 iterations), overlapping an uncached full race suite that passed.
  Production target dialing, its five-second timeout and assertions are unchanged.
- The capped gate now fails on any late message, missing source-only delivery,
  or insufficient coexistence progress (at least one third of source messages,
  plus nonzero bulk). It no longer silently accepts 85 late messages.
- A deterministic red/green regression found that Deadline's retry RTO started
  at library enqueue rather than transport admission. Queue residence could
  therefore trigger an immediate duplicate when the first copy was admitted.
  The retry clock now starts at completion. This fixes that bug, **not all
  capped lateness**: a single-CPU race stress still failed with 6/709 late
  messages in two retained rows. A source-only retry-credit experiment also
  failed (207 late) and was removed, not shipped. Further root-cause work is
  required; do not attribute these vnet/basic-conn results to direct GSO.

Sequential Normal/High short matrices on the retry-clock source each exit0,
all 12 cells zero late. No-bulk cells delivered 10001 each; bulk cells:

| Priority | D50 delivered / p99 ms | D150 delivered / p99 ms | D500 delivered / p99 ms |
|---|---:|---:|---:|
| Normal | 4269 / 29.584 | 4154 / 29.862 | 4153 / 29.703 |
| High | 7199 / 31.143 | 7201 / 31.583 | 7189 / 31.934 |

These short passes do not supersede the single-CPU stress failure. Two sequential
uncached full race suites on the retry-clock source (`clock-race1/2`) and vet
exited0. Final-source FEC race count=50 exited0 (317.556s, `clock-fec50`).
Failover rerun: 30 rows, all recovered, none died.

Additional host-local Cubic measurements overlapped validation and are not an
isolated performance ranking: Mac raw/EdgeWire medians 2008.49/1410.50 Mbit/s;
20-second RTT100 vnet medians 517.66/463.22 Mbit/s (three reps each). Raw RTT100
itself ranged 270.38–524.73 Mbit/s; this sample does not establish a library
root cause for the earlier unfavorable batch. Raw rows and failed capped stress
rows are retained under `followup_55a50ae` in the JSON evidence. Scratch logs:
`~/.hermes/cache/scratch/ew-v3-finish/`.

**Not completed:** sendmmsg, rate/SwitchConn OOB, path-change PMTU reset,
fixed-FEC/rate SDK overrides, ping-under-bulk/small-message/veth measurements.
No fork change, consumer update, library tag, main push or device traffic.

## Adaptive direct transport follow-up

Implemented in this candidate, not a completed adaptive-transport acceptance claim. No
fork change or admrl.3 tag was needed for receive batching/GRO: the dispatcher
uses x/net's Linux recvmmsg, splits UDP_GRO super-packets before ICE/QUIC
classification, and supplies its own ReadBatch so quic-go cannot steal STUN.
Selected direct tuples are atomically cached. QUIC retains GSO/ECN, buffer
configuration and DF/DPLPMTUD through OOBCapablePacketConn. Consent is consumed
by pion on the same socket; only the validated selected peer bypasses it.

Every preset retains its small initial receive window but shares 256 MiB
stream / 512 MiB aggregate connection ceilings. Existing quic-go receive
consumption/RTT feedback grows credit; no outbound BBR estimate is incorrectly
used as inbound BDP. Receiver-local `WindowCeiling` can only lower signed caps.
The ceilings bound outstanding stream credit, not total process RSS.

### Local bulk throughput

Three fresh connections per mode, three-second writes including startup,
delivered application bytes, combined endpoint process CPU seconds per Gbit.
Same pinned fork v0.64.0-admrl.2 and Cubic on both sides; raw is bare QUIC over
UDP, not pristine upstream and not the default BBR performance claim. All traffic
was host-local; Linux is an isolated arm64 Docker network namespace, loopback
MTU explicitly set. MTU9000 does not imply 9000-byte QUIC packets (the stack's
packet-buffer ceiling still applies). No device or lab WAN traffic was sent.

| Local path | Raw Gbit/s | EdgeWire Gbit/s | EdgeWire/raw | Raw CPU s/Gbit | EdgeWire CPU s/Gbit |
|---|---:|---:|---:|---:|---:|
| macOS loopback | 2.120 | 2.017 | 95.1% | 2.364 | 2.625 |
| Linux loopback MTU1280 | 10.086 | 8.916 | 88.4% | 0.279 | 0.294 |
| Linux loopback MTU1500 | 12.204 | 10.603 | 86.9% | 0.242 | 0.259 |
| Linux loopback MTU9000 | 12.004 | 10.335 | 86.1% | 0.247 | 0.268 |

These cells meet the approximately 15% bulk gap target. The first MTU1500
implementation missed it (9.298 vs 11.659 Gbit/s); eliminating per-packet address
resolution/locking produced the retained rerun above. Original logs remain in
scratch. They are not included as additional repetitions in the final median.

Pion vnet, unlimited modeled capacity, three-second startup-inclusive Cubic
runs (3 reps each); this is NOT the requested 100 Mbit/s–10 Gbit/s capacity matrix:

| RTT ms | Raw Mbit/s | EdgeWire Mbit/s |
|---|---:|---:|
| 1 | 4790.15 | 4731.49 |
| 20 | 742.56 | 898.36 |
| 50 | 768.03 | 817.47 |
| 100 | 412.55 | 428.96 |
| 200 | 225.49 | 226.10 |

A separate 15-second RTT100 batch was noisy and unfavorable (raw median 529.7,
EdgeWire 392.6 Mbit/s). These vnet runs do not prove WAN line-rate or absence of
all window limits; raising ceilings removes the known preset maxima, not every
bottleneck. Raw per-run rows, including this unfavorable batch, and all 30 failover
rows are checked in as `adaptive-transport-evidence.json`.

### PMTUD and failover

DPLPMTUD is enabled (`InitialPacketSize=1200`, discovery not disabled). Real direct
macOS qlog shows both endpoints advancing to payload MTU1436, `done=true`.
Linux with IP MTU1280 carried bulk and qlog advanced to payload1251; three-second
probe search was not yet `done`, so exact final convergence is not claimed.
Qlog evidence is retained in scratch `ew-adaptive-qlog{,1280}/`. A virtual-MTU
blackhole test and path-swap MTU reset still remain open.

Fast failover, five runs per cell (a/b/s, zero and real latency), all 30 recovered:

| Scenario | 0 latency median/max ms | Real latency median/max ms |
|---|---:|---:|
| a | 328.559 / 346.046 | 412.201 / 418.762 |
| b | 327.490 / 328.492 | 346.392 / 656.688 |
| s | 1827.716 / 1847.680 | 2249.325 / 2321.406 |

The initial socket implementation regressed live ICE restart (closed candidate
send errors terminated QUIC) and no-client accept timeout (capability selection
waited ten seconds outside the timer). Both were reproduced and fixed; the
original failed full race logs are retained. Targeted restart race repetitions
and the path/e2e race suites pass after the fixes. FEC race count=50 and vet pass.
Full final-suite statuses are recorded in the reliability ledger.

The new High capped smoke run exits zero but is NOT a universal lateness pass:
D150 without bulk observed 85 messages beyond D+one-way+10 ms (p99 162.427 ms),
while the other five cells had zero late. All three competing-bulk cells had
zero late (p99 30.797/32.201/31.940 ms). The gate asserts loss counters, not a
zero-lateness SLA; its exit code must not be presented as satisfying that SLA.
An additional contended full-race run failed `TestICELoopbackEndToEnd` with
TARGET_UNREACHABLE on parallel service dials; ten isolated race repetitions
passed unchanged. Final race9 exited0 and race10 exited1 with the same test,
including EOF. Root cause is not established and failures are retained; the
required two final consecutive green full suites are not satisfied.

### Explicit remaining acceptance gaps

- sendmmsg when GSO is unavailable is not implemented; no fork release was made.
- Nonzero signed rate caps and rescue SwitchConn retain the basic wrapper, not
  OOB; cap enforcement is preserved rather than bypassed. Billing remains at the
  service stream/flow layer; packet-rate enforcement is still at the path layer.
- A session starting relayed does not acquire OOB if it later becomes direct.
  A session starting direct splits GSO before relay fallback. New sockets get
  platform options, but QUIC's capability/MTU state is not renegotiated per swap.
- Fixed FEC override, local app rate-cap API and root SDK wiring remain open.
- Capped 100 Mbit/s–10 Gbit/s WAN matrix, latency under bulk, small-message rate,
  Linux veth, default-BBR bulk comparison and vnet MTU-limit tests remain open.
- No broad fairness, memory-RSS or arbitrary-loss performance claim is made.

## Outcome-hook and capped-priority follow-up

Uses `github.com/AdmrlOS/quic-go v0.64.0-admrl.2` (tag target
`a005cc9055c675af67fc6d877bf1148f7ad8b276`). Each Deadline submission owns one
terminal record: acknowledged / expired / lost-unknown at flow close. Datagram
packetization expiry callbacks and stream all-data+FIN ACK completion feed the
same ledger as admission, overload, timers and close. Completed records are
removed immediately; late callbacks cannot count them twice. Receiver delivered
is counted independently once. Fuzzing ran 835513 cases in 11 seconds; the real
QUIC partition test covers both transports, seeded 18% packet loss and close
before/around/after expiry. Sender expiry is not receiver loss: even a delivered
D50 message may expire if its acknowledgment arrives after D.

Root causes and changes:
- BBR STARTUP retained a monotone old pacing rate while application-limited
  samples changed the bandwidth maximum. Bound the actual controller callback
  consumed by quic-go's token-bucket pacer (not just diagnostics) to 1.25x the
  current estimate after data capacity is established. Normal PROBE_BW's
  1.25/.75/1/... cycle still averages exactly 1x the estimate; startup bootstrap
  remains untouched. A deterministic 10 MB/s retained rate vs 1 MB/s estimate
  reproduces the bug and now returns at most 1.25 MB/s. This is a bound plus
  measured link behavior, not a claim of instantaneous rate equality.
- High's 80% share admitted small payloads without their packet overhead, while
  retransmissions bypassed that share. Debit a conservative 80-byte per-message
  envelope and bound retry credit too. Serial per-packet timer pacing was tried
  and rejected: it produced deadline-sized application backlog. Retry admission
  now rejects excess credit without waiting. No-bulk datagrams retain QUIC's
  single pacing clock to avoid application-limited capacity lock-in.
- Lossy already holds source/repair scheduler tickets: a second reservation in
  the shared queue broke FEC and payload metering. Restrict the new reservation
  to DL_DATA; the failed runs are retained, not counted as accepted.

Five-second 5 Mbit/s FIFO, RTT40, seed42, 10001 submissions/cell. Same connection
Reliable bulk. Before = previous reservation ledger; after = new short local
cells. Late threshold is unchanged at D+one-way+10ms. Runs overlapped race work,
so throughput differences are smoke evidence, not an isolated ranking.

| Priority | D ms | Delivered before / after | Late before / after | p99 after ms | FIFO max after ms | Bulk after bytes |
|---|---:|---:|---:|---:|---:|---:|
| Normal | 50 | 5477 / 4211 | 0 / 0 | 29.864 | 8.885 | 1920915 |
| Normal | 150 | 5481 / 4222 | 0 / 0 | 81.617 | 7.310 | 1913744 |
| Normal | 500 | 5482 / 4226 | 0 / 0 | 38.727 | 24.124 | 1913744 |
| High | 50 | 8400 / 7212 | 6842 / 0 | 31.457 | 11.226 | 1371088 |
| High | 150 | 8530 / 7192 | 5857 / 0 | 30.917 | 9.678 | 1265584 |
| High | 500 | 8654 / 7182 | 2852 / 0 | 31.322 | 10.500 | 1194048 |

All six no-bulk cells delivered 10001/10001 with zero late; p99 28.907–30.097ms.
All 12 raw rows are in `outcome-reservation-evidence.json`. Lower admitted share
is an intentional overhead/retry budget, not a claim of unchanged throughput.
Uncapped datagram 2000/s loss0: 4000/4000 each D, p99 20.128/20.089/20.056ms.
Loss10% delivered 3582/4000/4000. Loopback stream spot: direct 169.39 MB/s,
scheduled 80.49 MB/s (prior 193.57/84.20; concurrent, not matched regression proof).

Remaining: no new coexistence/step-response/high-RTT sustained-load matrix,
NIC wire-time cancellation, or production/consumer acceptance. BBR retains
intentional short probe gain above its estimate; no fairness proof is claimed.
Validation evidence lives in `~/.hermes/cache/scratch/qgo-fork/`.
A second sequential capped matrix on final code (`published-high/normal`)
contains all 12 rows, again zero late. High bulk delivered 7182/7182/7200,
Normal 4209/4237/4261; all no-bulk cells delivered 10001. This repeat did not
overlap the race/FEC processes. FIFO maxima stayed at or below 11.743ms.

Final code at `56be02a`: two sequential uncached `go test -race -count=1 ./...`
exited 0 (`accept-race1`, `accept-race2`), `go vet ./...` exited 0, and
`go test -race ./internal/session -run '^TestFECOverLossyPath$' -count=50`
exited 0 (`accept-fec50`, 316.711s). Gofmt and diff-check are empty.
Earlier `final-race{1,2}` and `fec50` failed after the double-reservation change;
the DL_DATA-only correction fixed the reproducible regression. No assertions
were loosened. Fork ordinary full suite passed; its focused race suite explicitly
excluded the documented upstream-only TestFrameParserAllocs measurement.


## Implementation and boundary

- `github.com/AdmrlOS/quic-go v0.64.0-admrl.1` replaces upstream v0.63.0 with
  no local replace. The dependency-only commit passed the complete ordinary suite.
- `internal/cc` ports Hysteria standard BBRv1 from
  `ca8fbd874fd6ca82413948de6dc5924405e103e1`, preserving Toby's MIT notice in
  `LICENSE.hysteria` and source headers. Original packet-number/byte types become
  int64; monotonic time becomes Go time.Time; the duplicated Hysteria pacer is
  removed (the fork retains upstream pacing). Individual callbacks remove only
  the explicitly ACKed/lost sampler entry, not lower outstanding packets.
- `CongestionControl` is a local client/server/session option, never a grant
  field. Empty or bbr selects BBR; cubic retains the fork's upstream controller.
  BBR is the requested experimental default, not a production-readiness judgment.
- Deadline datagrams retain t0+D; Lossy frames retain the source submission's T;
  deadline ACKs have no expiry. Packetization discards expired frames and counts
  them in `Stats.DatagramsExpired`. Streams retain CancelWrite at expiry after FIN.
- Atomic BBR bandwidth/pacing snapshots feed Deadline queue admission and repair
  budgeting. A 10% reserve and bounded cold start apply. Shared application pacing
  also bounds stream writes. Queue-delay backoff is experimental and insufficient
  for the capped-link gate below. No physical bottleneck-capacity guarantee.

Expiry is checked at packetization, not NIC transmission. Encrypted packets,
QUIC's downstream send queue, kernel queues and the external network FIFO cannot
be retracted. No allowance for an uncancellable transport-frame backlog remains.
`DeadlineExpired` still counts unacknowledged messages at sender deadline, even
when a receiver delivered them but its ACK arrived later. It is NOT an exact
receiver-loss or unique-never-transmitted counter. This is an open conformance
issue, distinct from transport frame expiry.

## CPU-stress attribution and local override follow-up

Code commits: `6dafcd7` (local overrides), `7b52470` (packetization retry
clock), `6f0ea63` (separate virtual-link clock and transport receipt measurement).
The test-only observer records submit, completed transport admission, the fork's
packetization/expired/discarded outcome, receiver atomic delivery, and app Recv.
Every late message logs its full timestamp arrays, including repeated copies.
`deadline-stress-attribution.json` retains all late identities and original rows.
Times are nanoseconds relative to the payload's local submission timestamp;
these are same-process observations, not synchronized cross-host clocks.

The second retry-clock product defect is real: a successful SendDatagramDeadline
only admits a copy into QUIC. Starting RTO there can enqueue retries before the
first copy is packetized. The new in-transport state is set before calling QUIC
(the outcome can precede the call's return), cleared by the outcome callback,
and prevents retries while retained. The deterministic regression failed before
this correction and passed afterwards; no expiry timer/assertion was relaxed.

Attribution does NOT support calling all remaining lateness an app timestamp
artefact. In `packet-clock-stress` (40 CPU1/4 race cells), 1018 late messages had
their first packetization within D150, but receive at 175.231–443.929 ms and app
at 180.202–465.716 ms. The post-packetization path, not the sender expiry queue,
accounts for those tails. `wall-final-stress` retains another 457 late identities;
one outcome clock read 150.051 ms (51 microseconds after D), which is not a
NIC timestamp or evidence of when the dependency's prior expiry check ran.
The original attribution run also retains D500 packetize at 448–452 ms with
receive at 532–536 ms; D50 examples packetize below 0.5 ms and receive at 74–80 ms.
Moving only the app timestamp would NOT correct these observations.

The wall-clock vnet router's processChunks sleeps for random jitter while holding
its global router mutex (`pion/transport/v5 v5.0.1`, router.go 438–445). Together
with the separate FIFO and receiver goroutines, it is CPU-scheduled simulated
network delay, not a fixed physical 40 ms RTT. A starved virtual link can exceed
the configured one-way delay. Expiry cannot retract encrypted packets already
handed to that path. The FIFO now avoids scheduling another timer for an already
due packet, but the failed wall stress is still retained. No receiver wire expiry
field or clock synchronization was invented.

To distinguish transport behaviour from CPU-scheduled network time, the default
capped gate now runs real QUIC under testing/synctest with a bounded asynchronous
5 Mbit/s serialization FIFO and independent 20 ms propagation each way, not vnet.
The no-bulk all-delivered and bulk progress assertions, D values, offered rate,
and strict zero-late threshold are unchanged. Receiver latency is captured at
transport atomic delivery; app latency is reported separately. This model has no
random jitter; it is explicitly NOT a matched wall-clock performance comparison.
EW_GATE_WALL=1 retains the original vnet gate and its strict assertions. The
virtual gate can establish protocol/queue behaviour under CPU1/4 race scheduling,
but cannot promise physical wall-clock latency under arbitrary CPU starvation.

Local overrides are sender policy: client/server Options.FixedFEC pins Cauchy
K=2..64/M=1..64, constrained by the Lossy flow's latency and overhead budgets;
Options.LocalRateMbps caps outgoing packet bytes without reducing ingress or
raising the signed limit. Zero preserves adaptive/default behaviour. Invalid
pairs/rates fail; a valid but infeasible code reports budget_unmet. No signed or
negotiated option fields were introduced; capped wrappers still use the basic
non-OOB path. Root one-call customer SDK remains outside this engine change.

### Local acceptance evidence (6f0ea63)

- Two sequential uncached `go test -race -count=1 ./...`: frozen-race1 and
  frozen-race2 both exit 0. `go vet ./...`: frozen-vet exit 0.
- Capped matrix: 12/12 strict cells passed (Normal/High × D50/150/500 × bulk
  off/on), all zero late; every no-bulk message delivered. The original wall-vnet
  short matrix also passed 12/12, zero transport late, no-bulk complete.
- CPU1/4 race: virtual-cpu-stress and virtual-final-stress each contain 40 cells
  (20 per CPU), zero late, no-bulk complete. A frozen-source repeat is recorded
  separately below. These are virtual-network-time results, not wall stress passes.
- Frozen-source CPU1/4 race repeat: frozen-cpu-stress exit 0, 40/40 cells,
  zero transport/app late and all 10001 source messages delivered per cell.
  Frozen matrix high/normal exits 0, 12/12 strict cells. FEC race count=50:
  frozen-fec50 exit 0 (316.723s). No production code changed during frozen runs.
- Raw rows and exit codes: `deadline-local-gates.json`. Logs/status files:
  `~/.hermes/cache/scratch/ew-v3-finish/`. Earlier unfiltered wall stress exits 1
  remain acceptance limitations, even though the separate modeled gate is green.
- Red/green packetization regression plus admission/backoff compatibility: 20 race
  repetitions pass (`accept-clocks.exit=0`). Local override focused race tests
  pass ten repetitions. Gofmt and git diff --check are clean.

## Reproduction / artifacts

Task evidence: `~/.hermes/cache/scratch/edgewire-integration/` (ephemeral).
Versioned machine-readable observations: `transport-gates.csv`,
`transport-matrix.json`, `transport-test-evidence.json` alongside this document.

```sh
GOPRIVATE=github.com/AdmrlOS go test -race -count=1 ./...
go vet ./...
EW_MEASURE_CC=bbr EW_MEASURE_DEADLINE=1 go test ./internal/session -run '^TestDeadlineMeasurements$' -count=1 -v
EW_MEASURE_CC=bbr EW_MEASURE_LOSSY=1 go test ./internal/session -run '^TestLossyMeasurements$/r(100|2000)/b256/(random18|burst18)-rtt(150|300|600)' -count=1 -timeout=15m -v
EW_MEASURE_CC=bbr EW_TRANSPORT_GATE=1 go test ./internal/session -run '^TestTransport(Gate|CappedGate)$' -count=1 -timeout=15m -v
EW_MEASURE_CC=bbr EW_TRANSPORT_GATE=1 EW_GATE_SECONDS=180 EW_GATE_LONG=1 go test ./internal/session -run '^TestTransportGate$/deadline/rtt600/burst3' -count=1 -timeout=15m -v
EW_LIVENESS_GATE=1 go test ./internal/path -run TestTransportLivenessMeasurements -count=1 -v
```

Repeat bbr commands with cubic. Both use the same thin fork and datagram expiry;
this is not pristine-upstream vs fork, and no expiry-off ablation is claimed.

`TestTransportGate` runs the production EdgeWire sessions over real QUIC / vnet,
not symbol-erasure simulation; it bypasses ICE/TURN negotiation. Uniform +/-5 ms
jitter and seeded independent or Gilbert-Elliott p=.18 mean-3 loss apply to the
virtual network after establishment. No capacity limiter for high-RTT cells.
Source payloads 256 B, nominal 2000/s; submission stops after two seconds, so
blocked Lossy sends reduce submitted count rather than hiding elapsed time.
Reliable is saturating, not fixed-rate. Reported goodput counts receiver bytes
through a final 1+RTT second drain divided by submission duration; it is not a
steady-state link-rate estimator. Reliable drain can be incomplete on long RTT.
Lossy uses L=.001,T=300 ms,O=1; Deadline D=500 ms datagram. Original deadline and
Lossy harnesses retain their published methods (including nominal fixed counts).

The 5 Mbit/s sender FIFO is asynchronous and bounded at 200 ms, with reverse ACKs
uncapped. Bulk uses the SAME connection. Receiver late threshold is D+one-way+
10 ms. Those late packets are not direct proof of sender post-expiry emission;
FIFO delay can explain them. No sender identity/qlog wire-time audit is claimed.
Measurements and race suites overlapped: use these as failure/smoke evidence,
not precise isolated fairness or performance rankings.

## Gate ledger

| Gate | Result | Evidence / remaining issue |
|---|---|---|
| Dependency bump builds/tests before BBR | PASS | 2c66789; step1.exit=0 |
| CC selection and callbacks | PASS | selection red; BBR callback, PMTU/window and individual callback regressions green |
| Datagram expiry after controller stall | PASS locally | 32 queued frames expire across 1.1 s stall; zero receiver payload after resume, race test |
| Controller-independent loss stats | PASS locally | high-loss real-QUIC gates assert packet and byte loss, not controller-private counters |
| Deadline 40 ms matrix | Measured, not universal pass | 48 cells per controller, stream/datagram x rate x D x loss; artifacts retain all rows |
| Lossy original matrix | PARTIAL | high-RTT 18% subset only, 256 B, 100/2000/s, published budgets; not full 1100 B / lower-loss matrix |
| 18% random and mean-3 / 150/300/600 ms | FAIL offered-load/budgets | all three classes measured; high RTT remains below requested source rate; tables below |
| 5 Mbit/s no-bulk | PASS observed delivery | all submitted datagrams delivered in D50/150/500 short cells |
| 5 Mbit/s + Reliable bulk | FAIL | both progress, but large receiver lateness, low Deadline share and incorrect unique message expiry accounting |
| Multi-minute >=3 seeds | PARTIAL / PRIOR SOURCE | D500 / 600 ms / burst18 BBR, 180 s x seeds42/43/44 on c8a8079; not final-source or repeated for every key class/controller |
| Cross-connection BBR:Cubic and BBR:TCP Cubic | NOT RUN | same-connection bulk is not coexistence proof |
| 10->2->10 Mbit/s and RTT changes | NOT RUN | static FIFO and fixed RTT only |
| Fast/Economy/loss-aware liveness | SHORT SAMPLE | 30 s idle and loaded per profile; not long-run false-alarm bound |
| Failover regression | PASS focused | 30 rows; IP changes 0.327–0.418 s, silent death 1.779–2.315 s |
| Full race/vet | FAIL repeatability / vet PASS | Final f4e92eb acceptance-race-1=0, acceptance-race-2=1: TestFECOverLossyPath recovered 0, lost 80, sent 2 parity; no race detector warning. Earlier frozen pair also 1/0; targeted new regressions pass under race. |

## Adaptive signed liveness follow-up

Signed liveness is now a four-field bound, not a fixed timeout. Fast is
500/1500/4000/250 ms and Economy 2000/5000/15000/1000 ms (keepalive/min/max/grace).
Equal min/max pins an override. The endpoint uses completed inbound gaps over
32 observations; any observed missing opportunity retains a conservative .18
loss floor until it ages out. Ongoing silence never inflates the timeout.
The independent-erasure 1e-4 target is conditional, not a burst-loss guarantee.
Economy issuance raises an unspecified QUIC idle default to 32 s; an explicit
incompatible idle override is rejected.

Final matrix: 60 s per cell, 0/10/18% independent seeded loss, 40/150/600 ms
RTT, seeds42/43/44, idle and loaded: **54 cells, zero restarts at either end**.
All cells ran concurrently; this is stability evidence, not an annual false-alarm
estimate. JSON observations: `adaptive-liveness-evidence.json`.

| Observation | Before | After |
|---|---|---|
| Fast idle, 18%, 600 ms | 2 restarts/endpoint in prior 30 s seed42 | 0 in each 60 s seed42/43/44 |
| Fast loaded, all matrix cells | prior short subset 0 | 0 across 27 cells |
| Clean IP-change stream gap | prior 0.327–0.418 s | 0.325–0.419 s |
| Clean silent-death stream gap | prior 1.779–2.315 s | 1.776–2.324 s |
| 18% loss IP-change stream gap | not recorded | 0.202–0.859 s |
| 18% loss silent-death stream gap | not recorded | 1.881–2.505 s |

Failover: TestFailoverMeasure scenarios a,b,s, five runs each at zero and 40 ms
RTT (150 ms signalling RTT for the latter), 30 clean plus 30 lossy rows, all
recovered and none died. These use loaded probes; they do not prove the idle
lossy max-bound recovery tail. New loss variant uses EW_FAILOVER_LOSS18=1.
Two sequential uncached full race suites passed and FECOverLossyPath -race
-count=50 passed; go vet passed. An earlier background full-suite attempt
produced a truncated log/exit1 without a diagnostic and is not counted as green.

**Remaining gaps are NOT closed:** deadline-aware reservation against normal
bulk and exact-once sender terminal accounting are unchanged. No new capped
sharing or terminal-state property-test pass is claimed.

## Bandwidth reservation follow-up (partial)

Demand now persists between Deadline/Lossy submissions for up to 100 ms.
Admission bounds competing-bulk backlog to 2 ms at its weighted share, while
Reliable writes are paced against the remaining estimate. Control is excluded
from payload reservations. No new wire fields or configuration are added.

Five-second 5 Mbit/s FIFO, RTT40, seed42, 10001 source submissions each.
Late means beyond D+oneway+10 ms; bulk counts include drain. Runs overlapped
race suites, so this is smoke evidence, not precise performance ranking.
Raw rows: `reservation-evidence.json`; scratch logs including failed attempts:
`~/.hermes/cache/scratch/edgewire-reservation/`.

| D ms | Normal delivered before / after | Late before / after | p99 ms before / after | FIFO max ms before / after | Bulk bytes before / after |
|---:|---:|---:|---:|---:|---:|
| 50 | 1756 / 5477 | 1374 / 0 | 144.840 / 34.754 | 82.201 / 13.629 | 3084992 / 1994880 |
| 150 | 1848 / 5481 | 1299 / 0 | 232.344 / 35.174 | 83.166 / 14.021 | 3027856 / 2007248 |
| 500 | 3825 / 5482 | 2186 / 0 | 551.882 / 38.101 | 82.155 / 18.671 | 2438032 / 1988880 |

Normal no-bulk delivered 10001/10001 at each D, zero late, p99 28.729–29.037 ms.
High + bulk remains FAIL: D50/150/500 delivered 8400/8530/8654, late
6842/5857/2852, FIFO max about 85 ms. A 20% small-packet reserve and an exported
BBR pacing snapshot clamp also failed High and were reverted. The internal
BBR packet pacer still uses its gain; this is NOT full capped-link acceptance.

Uncapped datagram 2000/s spot cells, loss0, delivered 4000/4000 at D50/150/500,
p99 20.120/20.082/20.062 ms. With loss10%: 3640/3996/4000. Uncapped loopback
stream benchmark: direct 193.57 MB/s, scheduled 84.20 MB/s; no matched baseline,
so no uncapped bulk non-regression claim. New deterministic reservation and
admission tests pass under race. Earlier intermediate suites failed weighting,
FEC coexistence and payload metering; these were fixed, not weakened.

Exact-once terminal accounting remains OPEN and unimplemented. The pinned fork
provides aggregate datagram expiry but no per-message expiry callback or public
stream ACK completion. Aggregate counter subtraction is not identity attribution;
no terminal-state property/fuzz pass is claimed. No release acceptance is claimed.

Validation: two sequential uncached `go test -race -count=1 ./...` runs exited
0 (`final-race-{1,2}`), `go vet ./...` exited 0 and
`TestFECOverLossyPath -race -count=50` exited 0. Gofmt and diff-check were empty.
A final closed-flow pre-admission guard was added after the full-suite process
started; its focused race regressions passed. This distinction is retained.

## Historical liveness and failover

30 s, seed42, independent 18% loss, 600 ms RTT, ICE path test (not full session):
Fast idle 2 restarts per endpoint; Fast loaded 0. Economy idle/loaded 0.
Signed loss-aware 500/3600/250 ms idle/loaded 0. No local silent extension of the
grant; custom profile uses allowed signed values. This does not demonstrate
three-minute stability or the target false-alarm probability. Focused five-run
failover check passes; details in fast-failover.md. An unrestricted first
failover run hit its 10-minute harness timeout and is not a full-matrix pass.

## Findings / next work

1. BBR materially improves short random-loss throughput relative to Cubic, but
   does not satisfy the high-RTT Lossy/Deadline offered-load gate. Cold-start,
   ACK feedback and application admission can suppress FEC / offered load.
2. Application pacing at delivery bandwidth alone can lock capacity low;
   admitting at full startup gain refills the downstream FIFO. Current bounded
   probe/backoff is not a solved admission or fairness controller.
3. Deadline's connection datagram queue and the stream weighted scheduler are
   distinct share domains. Shared capacity pacing is wired, but Deadline does
   not yet receive enforced cross-domain weighted shares. Do not claim bulk
   yielding is fixed. Repair admission does not reserve an independent share
   against every reliable contender.
4. A zero-late post-stall datagram test does not prove strict wire-time expiry
   for all stream FIN/retransmit or encrypted downstream-queue cases.
5. Exact-once expired-message statistics require acknowledged/delivered state,
   not summing retry-frame expiry or all unacknowledged deadline timers.

These failures remain open rather than changing spec thresholds, hiding slow
submission time or representing coder-isolation results as end-to-end success.

## Final-source high-RTT short cells

Payload goodput Mbit/s (random / mean-3). Two-second submission, seed42;
not steady-state capacity and not matched source counts when Send blocks.

| RTT | Class | BBR random / burst | Cubic random / burst |
|---:|---|---:|---:|
| 150 | lossy | 2.003 / 2.251 | 0.359 / 0.472 |
| 150 | deadline | 2.518 / 2.707 | 0.402 / 0.538 |
| 150 | reliable | 4.143 / 4.618 | 0.421 / 0.549 |
| 300 | lossy | 1.012 / 1.041 | 0.294 / 0.347 |
| 300 | deadline | 1.306 / 1.220 | 0.350 / 0.408 |
| 300 | reliable | 2.030 / 2.206 | 0.364 / 0.391 |
| 600 | lossy | 0.468 / 0.480 | 0.426 / 0.401 |
| 600 | deadline | 0.594 / 0.542 | 0.279 / 0.276 |
| 600 | reliable | 0.657 / 0.680 | 0.291 / 0.093 |

## Capped FIFO / same-connection bulk

Deadline byte share includes final drain, not a simultaneous time-normalized share.
All no-bulk cells delivered 10001/10001, zero late beyond D+one-way+10 ms.

| CC | D ms | With bulk delivered | Late | Max FIFO ms | Deadline byte share |
|---|---:|---:|---:|---:|---:|
| bbr | 50 | 2171 | 1565 | 82.34 | 0.158 |
| bbr | 150 | 2217 | 1417 | 80.85 | 0.162 |
| bbr | 500 | 2336 | 1354 | 80.63 | 0.171 |
| cubic | 50 | 2828 | 2708 | 201.04 | 0.200 |
| cubic | 150 | 2820 | 2657 | 201.00 | 0.200 |
| cubic | 500 | 2950 | 2706 | 200.70 | 0.211 |

## Long-run diagnostic (prior source c8a8079)

180 seconds per seed, D500 datagram, burst18 mean3, 600 ms RTT, nominal
2000/s; seeds 42/43/44 delivered 277754/279159/279003 of 360001 each.
Goodput 3.160/3.176/3.174 Mbit/s; p99 752.230/731.241/736.576 ms.
Zero late beyond D+one-way+10 ms; message-expired counter falsely counts
all 360001 at each sender because application ACK arrives after D.
These ran before the final small-packet bootstrap fix and had no measured
admission estimate (bandwidth_Bps=0): they are NOT final-source gate proof.
Final-source three-seed, three-minute repetitions remain open.

Original-method matrix results: 48 Deadline cells per controller complete;
28 high-RTT Lossy cells completed with BBR; Cubic completed 14 low-rate
cells and all 14 high-rate cells returned context deadline exceeded.
The completed Lossy measurements remain budget failures, not acceptance.

## Integration-gap follow-up (partial; not release acceptance)

Evidence: `~/.hermes/cache/scratch/edgewire-gaps/`. Failed attempts are retained.
Candidate changes: protected unknown-path prior (18% loss, mean burst 3), removal of
an application-limited delivery-rate repair veto (shared connection pacing still
applies), a trailing-source-rate bound on group fill, and transport context expiry
mapped to UDP-style budget loss rather than an application error. Per-second
`FEC_TIME` logs expose feedback report counts/contents, k/m, off state and repair
veto counters. A 20-second harness is enabled with `EW_LOSSY_SECONDS=20`.

Root-cause evidence: before removing the duplicate repair veto, the 300 ms RTT,
L=.01/T150 random/burst cells rejected 1702/1748 repairs and emitted only
4.84/5.04% overhead, with 18.2/18.4% residual. Feedback continued to arrive and
protection was not switched off. Removing this veto restores sustained protection;
it does not establish universal residual-budget compliance. Catch-up after paced
repair bursts previously selected k=43 against a 300 ms/100 Hz source horizon;
a red/green regression bounds it using trailing source intervals.

Startup samples after these fixes (2 seconds, 256 B, 100/s, seed42):

| RTT ms | Random residual %, L=.01 / .001 | Burst residual %, L=.01 / .001 |
|---:|---:|---:|
| 150 | 1.0 / 0.5 | 4.5 / 0.5 |
| 300 | 1.0 / 0.0 | 1.5 / 0.0 |
| 600 | 1.5 / 1.0 | 2.0 / 0.0 |

These are startup transients, not steady-state SLA estimates. Parity is 81–89%.
Long-run complete final-source results are recorded separately; no missing cell
or failed run is a pass. The existing lossy-path FEC test passed 50 race-enabled
repetitions (314.239 s) after the startup change, before the later small fixes.

Deadline now participates in the stream scheduler, and paced writes debit only
actual chunks (previously up to 64 KiB was debited for a 1200-byte write). Paced
rounds are bounded by a 10 ms bandwidth budget. Deterministic red/green tests
cover these seams. This is still NOT capped-link acceptance: measured lateness
and low Normal delivery remain. High priority does increase delivered bytes and
makes bulk yield; it is not proof of the full SHOULD.

| D ms | Normal delivered / late | High delivered / late | Normal / High bulk bytes |
|---:|---:|---:|---:|
| 50 | 1824 / 1320 | 6866 / 5748 | 3059424 / 1656400 |
| 150 | 1920 / 1320 | 6897 / 5233 | 3025456 / 1621232 |
| 500 | 3789 / 2166 | 7337 / 4471 | 2458800 / 1437824 |

Each cell submitted 10001 messages over five seconds; bulk counts include drain.
External FIFO latency remains about 63–82 ms. Exact-once delivered/expired
accounting remains OPEN; frame expiry totals and unacknowledged timers are not
per-message delivery truth. No semantic relabeling is claimed as a fix.

Liveness remains OPEN: `spec/paths.md` section 11.2 explicitly forbids extending
a signed timeout at an endpoint. Automatic loss-aware profile selection belongs
at grant issuance and requires trusted pre-open measurements; a Fast grant cannot
silently become 3600 ms. No unauthorized spec or grant change was made.
Failover remeasurement (30 rows, five each, Fast) exited 0: median stream gaps
for a/b/s were 328.235/327.704/1827.421 ms at zero delay and
417.748/344.518/2272.499 ms with realistic delay. No clean-link regression observed.

### Follow-up final status

At 5a4cca6 (production code), followed only by the clean-link measurement switch
24d5e3a, two sequential uncached full race suites and vet exited 0:
`accept-race-{1,2}.{log,exit}`, `accept-vet.{log,exit}`. Final-source FEC also
passed 50 race repetitions (`accept-fec-repeat.exit=0`). Earlier compile failures
(incorrect measurement option name) and the iid oracle test's stale implicit
burst prior are retained in earlier logs; neither is represented as a pass.
Gofmt output and git diff --check were empty before the documentation commit.

Final 20-second full-run residual percentages (not a post-warmup-only estimate):

| RTT ms | Random L=.01/T150 | Random L=.001/T300 | Burst L=.01/T150 | Burst L=.001/T300 |
|---:|---:|---:|---:|---:|
| 150 | 0.05 | 0.10 | 2.55 | 1.90 |
| 300 | 0.05 | 0.10 | 3.20 | 1.20 |
| 600 | 2.00 | 0.40 | 4.90 | 4.00 |

All 12 cells completed (`accept-fec-20s.exit=0`), unlike earlier attempts that
surfaced transport context expiry as an application failure. Parity overhead
80.6–91.2%; the collapse to raw loss is fixed, but the 600 ms random budget and
bursty budgets remain failures. This matrix does not isolate the first two
seconds from steady state or provide multi-seed statistical confidence. The
final 2-second rerun (`accept-fec-2s.exit=0`) is retained independently; it observes
0–2% residual and 75.1–89.7% parity. The prior startup table is a separate run,
not overwritten to imply determinism.

Liveness reruns (`liveness-{0,1}.{log,exit}`) completed, all exits 0: Fast and
signed 3600 ms profiles, idle and loaded, clean and 18% loss, each observed zero
restarts per peer over 30 seconds. Fast's earlier two-restart result still stands:
no production liveness change was made, and a new zero-restart seed/timing sample
is not proof that the spurious-restart risk is solved.
