# Reliability implementation status

## FEC broad comparison follow-up (latest; local only)

| Criterion | Status / evidence |
|---|---|
| Default coder | Cauchy retained; RLC lowers delay but burst residual is not uniformly better; broad oracle coding-isolation matrix, not a real-QUIC SLA |
| Observed-failure headroom | Strongest admissible k/m on finalized residual violation, even if fitted model predicts success; old-source RED and fixed GREEN regression |
| Robustness | Native RLC and partial-close fuzz180s each, exit0/0; 8,783,680 / 7,805,238 executions; empty-repair infinite-loop corpus retained, old-source timeout reproduced |
| Feasibility | Exact ideal contiguous MDS-block DP;100/s10%GE5,18%GE3/GE5 exceed.1%; all other cells block-model feasible. No universal arbitrary-code impossibility established |
| Final local gates | Two sequential uncached full race0/0; vet incl examples0; combined FEC race count50 exit0; a/b/s30 recovered,0 died |
| Remaining | Real-QUIC steady residual-budget convergence, deeper true interleaving, isolated process CPU profiling, universal finite-delay feasibility converse; no live/deployment/consumer acceptance |

See [broad decision](fec-broad-decision.md), `fec-broad-evidence.json` and
[fec-finish.md](fec-finish.md). Prior entries below are historical.

## FEC follow-up (historical; local implementation, budget acceptance partial)

| Criterion | Status / evidence |
|---|---|
| Startup | First source no longer k=0 before interval estimate; conservative loss/burst/rate prior, first-report fast attack regression. Nine 2s vnet cells at 18% iid/GE3/GE5 x40/150/300ms observed zero residual |
| Interleaving | Repairs time-spread by burst estimate within remaining latency budget; source sends unblocked; emission-time overhead accounting |
| Pauses | Inactivity timer emits partial-close kind2/actual count with immutable k/m and virtual zeros; deterministic lost-source pause/resume recovery |
| Optional RLC | Negotiated/echoed coder, adaptive repair ratio, retained independent reduced rank, bounded64 window; roundtrip, erasure recovery, duplicate-rank and randomized exact reconstruction tests |
| Steady budget | **Not accepted**: separate60s cells after2s warmup still exceed L=0.001 on multiple profiles; Cauchy remains default. See [fec-finish.md](fec-finish.md) and raw JSON |
| Final local suites | Sequential uncached full race exit0/0, vet incl examples exit0; combined FEC race count50 earlier and final-source batches exit0 |
| Failover | Fresh a/b/s Fast:30 rows,30 recovered,0 died |
| Remaining | Wider RLC RTT/rate/seed matrix, adversarial fuzzing, CPU profiling, residual-budget convergence/infeasibility evidence; no live or consumer acceptance |

Earlier entries below are historical. Public `WithFECCoder` is additive; partial
Cauchy close uses a new fec2 kind requiring updated peers. No deployment.


## Rate-cap / sender-terminal follow-up (`71458c8`; partial)

| Criterion | Status / evidence |
|---|---|
| Signed/local cap direct OOB | Implemented; real UDP round trips preserve OOB interface and rate backpressure; ingress batch admission and oversized GSO byte-budget regressions pass |
| Sender terminal names | expired_unsent / unconfirmed split, deprecated aggregate retained; real-QUIC stream/datagram partition tests and exactly-once regression pass |
| Final local validation | Two sequential uncached full race suites, vet, FEC race count=50 exit0; strict capped 12 cells zero late; failover 30 recovered, none died |
| Isolated bulk | Three reps per mode: Mac raw/EdgeWire 2107.39/2038.61 Mbit/s; 20 s RTT100 vnet 318.00/448.71 Mbit/s |
| Remaining | SwitchConn OOB, actual Linux cap ECN/GSO validation, sendmmsg, path-swap/mid-session PMTU, ping/small-message/veth measurements remain open |

See latest transport-evaluation.md section. New raw evidence and exit files are
in ~/.hermes/cache/scratch/ew-adaptive-finish/. JSON evidence insertion was blocked
by tool approval and was not performed. No fork change, devices or deployment.
Earlier ledger entries below are historical and do not supersede this section.

## Deadline stress attribution and local overrides (latest)

- Local client/device options now implement fixed Cauchy k/m and an egress-only
  rate cap, with validation and per-flow overhead/latency constraints. No grant
  or FLOW_OPEN fields changed; see API.md and spec/client-api.md.
- A deterministic red/green regression found a second retry-clock defect:
  transport admission is not packetization. A copy still queued inside QUIC now
  blocks retries until the exactly-once outcome callback starts its RTO.
- Per-message submit/admit/packetize/receive/app clocks show the remaining
  wall-clock stress lateness is downstream of packetization, not simply an app
  goroutine timestamp. The virtual network itself shares the starved CPU and
  sleeps with its router mutex held. The wall gate remains available with
  EW_GATE_WALL=1; its failed evidence is retained, not relabelled green.
- The strict capped gate now has a separate synctest serialization/propagation
  model (real QUIC, 5 Mbit/s FIFO, 40 ms RTT). It excludes host scheduling time,
  rather than widening deadlines. This is a different measurement, NOT proof
  that a wall-clock endpoint never delivers late under arbitrary CPU starvation.

Local evidence at 6f0ea63: two sequential uncached full race suites and vet
exit 0; strict 12-cell modeled matrix and original 12-cell short wall matrix
exit 0, zero late and complete no-bulk delivery. Two modeled CPU1/4 race batches
of 20 per CPU pass all 40 cells each. This does not erase the failing original
wall stress. Versioned rows: deadline-local-gates.json; per-message failure
attribution: deadline-stress-attribution.json. Frozen-source repeated CPU1/4
race count=20 passes 40/40, and FEC race count=50 exits 0 (316.723s).
All validation is local; no device traffic or consumer/deployment acceptance.

## Latest local follow-up (`55a50ae`; partial)

| Criterion | Status / evidence |
|---|---|
| Loopback stress flake | Host TCP service dials reproduced resets and EADDRNOTAVAIL; 300-stream stress uses caller-owned net.Pipe while retaining real TCP/UDP round trips. Baseline red, fixed 150 race iterations across cpu1/4/12 green under parallel suite load |
| Capped gate validity | Now asserts zero late, complete no-bulk delivery and coexistence progress; explicit rejection regression passes |
| Deadline retry clock | Deterministic red/green: RTO begins after transport admission, not enqueue |
| High no-bulk lateness | **Still open**: new gate catches 6/709 late in cpu1 stress even after retry-clock correction. Failed retry-credit experiment removed |
| Full validation | clock-race1/2, clock-vet and final-source FEC race count=50 exit0 (317.556s) |
| Failover | Fresh a/b/s Fast, 5 x zero/real latency: 30 rows recovered, none died |
| Adaptive remainders | sendmmsg, wrapper OOB, path-swap PMTU, fixed-FEC/rate override, ping/small-message/veth work **not completed** |

`transport-evaluation.md` and JSON `followup_55a50ae` retain passing short
matrices alongside the failing stress evidence. This is not task completion.

## Adaptive transport acceptance ledger

| Criterion | Status / evidence |
|---|---|
| Direct socket OOB + single reader | Implemented for uncapped real-UDP ICE; selected-peer demux, preserved OOB, own ReadBatch, successful-byte diagnostics; 20 race repetitions of direct/GRO/segmentation tests and 3 Linux repetitions pass |
| Linux receive batching / UDP_GRO | Implemented in EdgeWire, no fork patch; recvmmsg dispatcher and pre-classification segment splitting |
| GSO/ECN/DF/buffers | Preserved through quic-go OOB; replacement sockets configured locally; relay GSO super-packets split before basic fallback |
| Restart / accept regression | Initial failures reproduced and fixed; live restart count=3 race pass; no-client accept count=3 race pass |
| BDP receive growth | Existing quic-go consumption/RTT autotuner no longer capped by fixed preset maxima; all presets 256/512 MiB ceilings, small initial; signed/local cap tests pass |
| PMTUD | macOS direct qlog MTU1436 done; Linux IP MTU1280 bulk pass, payload1251 probe event; exact convergence and vnet MTU gate remain open |
| Local bulk vs raw | 3 reps: Mac 95.1%, Linux MTU1280/1500/9000 88.4/86.9/86.1% of same-fork Cubic raw UDP; CPU and raw rows in adaptive-transport-evidence.json |
| Fast failover | a/b/s, 5 reps x 0/real latency, all 30 recovered; silent-death real median 2.249 s |
| Deadline capped / Lossy smoke | Normal and High gate commands exit0; High D150 no-bulk has 85 late observations, so not an all-cells lateness pass. Six 18%-loss short Lossy cells exit0, not long-run budget acceptance |
| Repeated FEC / vet | `TestFECOverLossyPath -race -count=50` exit0; vet exit0 |
| sendmmsg, OOB through rate cap/SwitchConn | **Open**; basic wrappers preserve existing enforcement, no fork release |
| Fixed FEC and app-local rate override | **Open**; unavailable options are documented, not claimed implemented |
| Full WAN capacity/latency/message/veth matrix | **Open**; unlimited vnet RTT cells only, unfavorable long RTT100 retained |

Initial failed race logs (`ew-adaptive-race-wip`, `race1`) remain in scratch;
`race3/4` and `race5/6` were sequential green runs at their then-current snapshots.
A later contended `race7` failed parallel service dials with TARGET_UNREACHABLE;
ten isolated e2e repetitions passed unchanged. Do not erase that unresolved
intermittent failure with subsequent greens.

Final snapshot `e696148`: sequential uncached race9 exit0, race10 exit1
(`TestICELoopbackEndToEnd`, TARGET_UNREACHABLE/EOF under 300 parallel service
dials). **The required two final consecutive green suites are NOT satisfied.**
No assertion was weakened. Vet8 and FEC50 exited0; no race detector report was
observed. The full task remains incomplete despite the measured local bulk gain.

## Outcome-hook acceptance ledger

| Criterion | Local evidence |
|---|---|
| quic-go v0.64.0-admrl.2 | Published exact tag, no replace; per-datagram disposition and all-data+FIN ACK channel |
| Exact-once sender partition | Implemented: submitted = acknowledged + expired + lost-unknown at flow close; real QUIC both transports with seeded 18% loss and close timing; 835513 fuzz cases |
| Receiver delivered once | Independent counter after atomic delivery, duplicate window retained |
| High capped D50/150/500 + bulk | Zero late in all three short seed42 cells; FIFO max 9.678–11.226ms; lower admitted source throughput explicitly retained |
| Normal capped and no-bulk regression | Normal zero late at each D; all six no-bulk cells delivered 10001/10001, zero late |
| Full local validation | Two sequential uncached full race suites, vet, and FEC race count=50 all exit 0 on 56be02a; prior failed attempts retained |
| Pacing above estimate | Retained startup maximum bounded to 1.25x established estimate; PROBE_BW cycle averages 1x in deterministic test; not an isolated long-run fairness/capacity proof |

See `transport-evaluation.md` outcome-hook follow-up and
`outcome-reservation-evidence.json`. Prior sections below are historical and do
not override this ledger. No device traffic, deployment, consumer synchronization,
main update or library tag was performed.

## Integration-gap follow-up

Signed adaptive liveness is locally implemented: four-field grant bounds,
strict validation/vectors, issuer idle-budget resolution and inbound-gap
adaptation. 54 60-second matrix cells had zero restarts; 30 clean plus 30
18%-loss failover rows recovered. See `adaptive-liveness-evidence.json` and
`transport-evaluation.md`. The 1e-4 false-silence model remains conditional on
independent loss and estimator accuracy, not a measured long-run guarantee.
Deadline-aware bandwidth reservation is partially implemented and measured locally
against Normal Reliable bulk. High-priority capped-link acceptance and exact-once
sender terminal-state accounting were OPEN in the prior reservation follow-up.
The new outcome-hook follow-up below supersedes that accounting status.


Protected startup, repair pacing, catch-up horizon, transport-expiry drop handling
and cross-domain scheduling fixes are locally tested in this candidate. See the partial
follow-up in `transport-evaluation.md` for before/after measurements and explicit
remaining budget, capped-lateness, signed-liveness and exact-once accounting gates.
No release or live acceptance is claimed.


## Current spec and implementation delta

Owner-approved sender-local rules now live in `spec/transport.md`: random-loss-aware
congestion control recommendation (RFC 9002 section 7), strict sender expiry,
capacity-aware admission and implementation-independent conformance scenarios.
`spec/reliability.md` adopts Cauchy k/m, O=1 and trailing-second admission;
`spec/wire.md` defines source-position and cross-report burst counters;
`spec/paths.md` defines issuer-selected signed loss-aware liveness. These are
requirements, not a declaration that the reference implementation meets them.

- Implemented: finalized-position denominator, fast attack / 1/8 decay for loss
  and burst estimates, ignoring empty reports, with a deterministic 250 ms
  loss-step reaction test. The old monotone maximum could retain stale loss
  indefinitely; the old arrival-plus-repair denominator mixed report windows.
- Implemented: independently solvable RLC subset recovery despite deficient total
  window rank. This still rebuilds elimination from bounded equations: it is NOT
  incremental production RLC, and RLC is NOT negotiated.
- Integrated: private AdmrlOS/quic-go v0.64.0-admrl.1, attributed internal BBRv1,
  sender-local bbr/cubic selection (default bbr), controller-independent loss
  statistics and atomically published bandwidth/pacing diagnostics. Deadline and
  repair admission use the real estimate, with shared stream/datagram pacing.
- Integrated: original Deadline / Lossy expiry retained through QUIC datagram
  packetization; control ACKs remain unlimited. Stall conformance test verifies
  32 expired transport frames and no stale receiver payload after resumption.
- Applied: default Lossy overhead cap 1.0; explicit per-flow caps are unchanged.
- Still open: interleaving implementation/mean-3 measurement, partial-group pause
  closure, incremental bounded-rank RLC and negotiated streaming wire integration,
  adaptive per-repair RLC ratio, exact acknowledged-stream expiry counting and
  exact-once message expiry accounting. Capped-link sharing, high-RTT offered-load,
  coexistence and step-response gates are not declared satisfied. See
  [transport evaluation](transport-evaluation.md) for measured failures and scope.

See `fec-evaluation.md` for the repeated 576-cell coding-isolation matrix. No
live hardware, consumer source sync or deployment is claimed.

## Multi-parity evaluation update

Cauchy is the experimental negotiated Lossy default in this candidate; the older XOR ledger
below is historical evidence, not a description of the current negotiated coder.
GF(256) arithmetic and randomized erasure reconstruction tests cover k,m<=64;
a 15-second fuzz run executed 403791 cases without failure. Bounded RLC with
RFC8681 coefficients is a prototype only, not a negotiated production option.

| New acceptance gate | Status |
|---|---|
| Multi-parity codec/wire/client/device | Implemented; multiple-loss wire round trip and negotiation locally verified |
| Adaptive k,m / burst feedback / budget_unmet | Implemented; iid and Gilbert-Elliott prediction, byte cap and measured violation tests |
| New vectors | Regenerated `spec/vectors/lossy.json`; Cauchy parity unit vector |
| Measurement profiles | 576 isolated-code rows complete; selected real QUIC runs only |
| 18% end-to-end target | **Not met**: unlimited-link QUIC runs remain queue/congestion limited |
| Low-rate bursts | **Not met** at some requested T/L/O budgets; infeasibility surfaced |
| RLC production | Deferred: prototype jitter/rank/eviction limitations |
| Fast idle 600 ms RTT | One restart per peer in 30 seconds; traffic case zero; signed liveness patch proposed |
| Reliable 18% | 268 kbit/s at 150 ms RTT, 157 kbit/s at 600 ms, short local samples |
| Arbitrary-window cap / source pause bound | Still incomplete; concrete proposed contract text |

See [method, tables, decision](fec-evaluation.md), full CSV and
[proposed spec patches](lossy-spec-proposals.md). No CC change or deployment.


Phase 2b Lossy is **experimental and incomplete**, not a completed C1/D1
implementation. The fec2 protocol path, feedback, group controller and device
forwarding are implemented. Literal any-window overhead and hard recovery-latency
requirements remain unsatisfied; see the ledger and proposals below.

## Phase 2b Lossy acceptance ledger

| Spec criterion | Evidence / status |
|---|---|
| 6.1 rel/budgets/coder negotiation | `TestLossyNegotiationAndUnprotectedFormat`, `TestLossyDefaultUsesFec2`, `TestLossyRejectDurationBeforeConversion`; xor mandatory, default L=1 uses fec2. Existing missing-rel close test retained. Explicit default/absent budget encoding validation still needs tightening |
| 6.1 fec2 data/parity and fixed group k | `TestFECWireVectors`, `TestLossyReceiverVariableGroups`, `TestLossyCoderHasNoFixedKField`; fixed-k negotiation returns 13, no format fallback. `spec/vectors/lossy.json` plus legacy aggregate vectors updated |
| 6.1 message limit | `TestLossyNegotiationAndUnprotectedFormat` reports path payload minus varint minus 7 and rejects +1; protected maximum parity's extra two bytes remain a spec question |
| 6.2 ordered delivery / single repair / duplicates | Existing exhaustive `TestFECRecoversOneLossPerGroup`, reorder and metering tests now use seven-byte fec2 headers; adaptive real-path loss test retained |
| 6.2 T from first revealing datagram | synctest `TestLossyGapDeadlineFromFirstEvidence`, `TestLossyGapNotTimedFromEarlierData`, `TestLossyGapTimerNotExtendedByPartialFill` |
| 6.2 >32 groups / wrap / late | `TestFECWholeGroupMissingAndResync`, constant-time hostile jump test, variable groups late-drop; dedicated wrap test remains missing |
| 6.2 rx/raw/final windows | `TestLossyWindowCountersRepairAndExpiry`, `TestLossyUnknownGroupCountsOne`; wholly unknown group counts one, duplicate data does not increase rx |
| wire 6.6 reports | `TestLossyFeedbackSentAndConsumed`; 250ms periodic active reports on critical control stream; raw charged on repair/finalization, not first gap discovery (clarification proposed) |
| 6.3 immediate data / adaptive k | `TestFECWireVectors` and budget controller tests; each datum sent before parity, choose only at group boundaries. Recent loss retained across clean report (`TestLossyControlZeroLossFeedbackDoesNotEraseRecentLoss`) |
| 6.3.1 overhead | `TestLossyParitySlidingWindow` proves trailing admission, including length bytes. **Incomplete:** no proof or enforcement for arbitrary future one-second windows as old data expires; proposal documents counterexample |
| 6.3.2 latency | `TestLossyControlBudgets` bounds k by measured mean interval. **Incomplete:** actual recovery can exceed T after pauses/jitter/QUIC congestion; measurements retain violations |
| 6.3.3 parity off/on | `TestLossyControlHysteresisAndNoticeRate` checks five clean seconds; `TestLossyReactivatesOnFirstLossReport` gives immediate loss-triggered on precedence over optional two-second toggle spacing. Another off requires five clean seconds; precedence proposed for clarification |
| 6.3.4 strongest / notice | `TestLossyControlBudgets`, rate test; strongest byte/latency-allowed k on modeled unmet loss and notice at most once/10s. Dedicated end-to-end notice delivery test remains missing |
| L=1 | Controller and negotiated echo tests: no parity |
| 8 caller-supplied device UDP socket | `TestLossyContainerDialerEchoAndMetering`, protected/unprotected; vnet-only container socket, undialable host Address, exactly one dial per flow |
| 10 metering | Existing recovery/duplicate test plus container echo: service delivery once, no parity/header/duplicates; scheduler rejection excluded |
| Measurements | 32-cell real-QUIC random/burst matrix, 40ms RTT, 100/2000msg/s, 256/1100bytes, two budget tuples; [results](lossy-measurements.md). Not universal budget compliance |

Spec questions and counterexamples: [Lossy proposals](lossy-spec-proposals.md).
Root customer SDK remains outside this phase. The small phase 2a remainders
were not completed: exact ACK-completion expiry-after-FIN accounting and shared
stream/datagram fairness still need substantive work. Strict downstream expiry
and loss-based congestion-controller replacement remain parked; no quic-go
fork or module-cache modification was made.

## Phase 2b validation

At code commit `7ce04c4`, `go vet ./...` and two sequential uncached
`go test -race -count=1 ./...` runs all exited 0. Exact output and status files:
`~/.hermes/cache/scratch/edgewire-lossy-final-{vet,race1,race2}.{log,exit}`.
Targeted Lossy tests passed ten race repetitions after the final controller fix.
The first two race attempts failed on unsynchronized test observations of future
gap-timer callbacks; those logs are retained as `edgewire-lossy-race{1,2}`.
The test reads were synchronized in `3f53f0e`, not hidden by relaxing assertions.
`gofmt -l internal/session internal/forward spec` is empty; `git diff --check`
passes. Measurement process exited 0 and produced all 32 expected cells. Later
changes to this ledger/API/measurement interpretation are documentation only.

## Phase 2a Deadline

Phase 2a remains **experimental and incomplete**. Both low-level transports
work, including caller-supplied service dialers, but strict downstream deadline
expiry and exact stream expiry-after-FIN counters are not complete. The root
customer SDK is outside this phase. Do not mark this release phase complete.

## Acceptance ledger

| Requirement | Status / evidence |
|---|---|
| Duration, transport, window and foreign fields | Implemented; `TestDeadlineRejectDurationBeforeConversion`, `TestAdmitRelSeam`, existing 5.1 policy tests |
| Queue one message; atomic Read/Write; size check | Implemented at session Flow; `TestDeadlineMessageReadWrite`, `TestDeadlineMaxMessageSizeUsesPathLimit` |
| Uni stream header + FIN; bounded credit wait; reset at D | Implemented; round-trip, queued expiry, partial reset tests. Exact successful-but-unacknowledged expiry counter **incomplete**; `SendStream.Context` is not an ACK completion hook |
| Datagram window / duplicate / wrap | Implemented; delivery, bitmap/wrap and independent per-direction W negotiation tests |
| RTT RTO / 1.5x backoff / remaining srtt/2 / shrink | Wired; backoff/shrink tests plus blocked/rejected-queue backoff regressions. Dedicated deterministic srtt/2 boundary test still **missing** |
| Per-connection datagram queue | Lossy (including FEC), kicks, DL_DATA and critical DL_ACK now use one sender. Weighted 1/4/16/64 byte credits, EDF within class; non-Deadline expiry 25 ms, Deadline original D. Existing stream scheduler admission still runs for Lossy. Complete shared stream/datagram scheduler fairness proof remains **incomplete** |
| Queue rate/memory bounds | Trailing-second transmitted bytes, 1200-byte cold minimum, 4096-frame cap. Application/window queues separately bounded; full connection-wide aggregate and window-pressure acceptance remains **incomplete** |
| No expired library first/retry admission | Deterministic `TestDeadlineQueueCongestionExpiresBeforeFirstOrRetrySend` exercises blocked Add. ACK/expiry/close cancellation tests cover queued copies. Strict quic-go wire-time expiry **blocked** by uncancellable downstream frames |
| Retry cancellation / backoff under pressure | Implemented; `TestDeadlineAckCancelsQueuedRetransmissions`, `TestDeadlineExpiryCancelsQueuedRetry`, `TestDeadlineFlowCloseCancelsQueuedData`, blocked and full-queue backoff tests. At most one queued copy per unresolved message |
| ACK policy | 2-DATA / first+5 ms / prompt gap/dup / >=1 ms admission separation. No periodic ACK flush. synctest policy and full-queue retry tests pass. Full-queue state retained; already queued stale ACK coalescing/calibration remains open |
| Auto selection | Observes submission before application queue wait; `TestDeadlineAutoObservesSubmissionWhileSenderBlocked`, live auto and policy/idle hysteresis tests |
| Application overload | Blocks until original D for capacity, then counts expiry and returns success; synctest `TestDeadlineOverloadWaitsUntilExpiry`. Closed flows still error. Proposed spec clarification below |
| Device forwarding | `TestDeadlineContainerDialerEchoAndMetering` exercises both transports into a virtual container UDP echo socket through caller dialer, with an undialable host Address and exactly one dial |
| Metering | First datagram once, no retry/ACK charge; successful partial stream payload writes now count accepted n; `TestDeadlinePartialStreamWriteMetered` red/green, both-transport once tests, forwarding echo counts tx/rx once |
| Measurements / congestion | Full 48-cell 40 ms matrix, 18-cell 2 ms random-loss diagnostic, qlog cwnd/in-flight and ConnectionStats loss counters; see [results](deadline-measurements.md). Link already has no bandwidth cap; more physical capacity cannot disable QUIC's loss response |
| Deterministic timing coverage | synctest ACK, overload, blocked queue expiry, real-QUIC blackhole residue. Full stream credit/reset, srtt/2 and weighted all-class fairness timing coverage remains **incomplete** |

## Late delivery root cause and contract conflict

The pinned quic-go v0.63.0 `connection.go:3038-3061` copies each DATAGRAM into
`datagramQueue.Add`; `datagram_queue.go:44-68` blocks when 32 slots are full.
There is no deadline/context/cancellation parameter and the packetizer does not
know the application's original D. Pre-call expiry checks cannot retract a frame
already there or the single blocked Add. One connection-wide sender now bounds
this residue across all producers, not just Deadline.

`TestDeadlineCongestionResidueBound` runs real QUIC under synctest, blackholes the
link while sending 1000 messages, waits beyond every 50 ms deadline, then restores
the link. It observed 29 late deliveries after >1 s, zero additional Add
completions at restoration, and verifies the <=32+1 queue residue bound. This
**disproves** the premise that 33 frames imply only ~20 ms of lateness: the
calculation presumes sustained 4 Mbit/s service, but QUIC may have no congestion
budget for much longer. Already in-flight network packets and application
receive backlogs are separate from that queue bound.

The library bugs fixed here were stale queued retries after ACK/expiry/close,
multiple queued copies and exponential backoff repeatedly advancing without any
new transmission (including integer overflow after repeated queue rejection).
They waste budget but are not the sole cause of the observed late tails; the
new matrix retains the downstream delay rather than hiding/filtering arrivals.
Stream p99 near D+20 ms on a 20 ms one-way link is compatible with sender reset
at D and data already in flight, not proof that the reset failed.

A strict no-wire-transmission-after-D rule needs an expiry-aware downstream
transport API/fork; it cannot be honestly claimed with this pinned public API.
No module cache modification or unapproved dependency fork was made. Proposed
32+1 residue, stream counting, ACK pressure and overload wording is isolated in
[spec proposals](deadline-spec-proposals.md); normative spec is unchanged.

## Stream abandonment and counters

At D, CancelWrite(0x100) is called even after Close. quic-go send_stream.go:637-642
supports aborting outstanding delivery after Close; its Context ends on Close,
not ACK completion. The body does not test completed before queuing reset.
Counting every unconditional timer would label successfully delivered messages
expired, so the existing exact expiry counter remains incomplete rather than
being replaced with a false number. Successful partial payload writes count n
once even if the remainder fails. Stream headers never count.

## Remaining gates

- Expiry-aware/cancellable downstream admission/packetization or explicit owner
  approval of the proposed weaker residue contract; no claim of finite late bound.
- Exact stream acknowledgement-completion/expiry accounting after FIN.
- One proven shared stream/datagram weighted scheduler, deterministic per-flow
  fairness, remaining srtt/2, credit/reset and aggregate queue/window pressure.
- ACK queued-state coalescing and quantitative ACK-policy baseline comparison.
- Final thresholds remain provisional; no crossover calibration claimed.

## Historical path-test fix

`TestLossyButAliveDoesNotRestart` reproduced at prior good baselines under idle
random loss: consecutive missing keepalives legitimately trigger recovery. It
now carries bidirectional traffic every 20 ms for the alive invariant; a separate
blackhole test retains silence recovery coverage. No path implementation change
was made in this follow-up.

## Validation

Targeted Deadline tests and container forwarding tests pass. The first two full
race runs (`edgewire-2a-final-race{1,2}`) exited 1: a test-only unsynchronized
ACK queue read and Lossy's new queue-drop error broke `TestFlowPriorityRatio`.
Both were fixed in `54f1aa3`; the two regressions pass five race repetitions.
Those failed logs are retained, not replaced by the later verification runs.
Final validation at `54f1aa3`: `go vet ./...` exited 0; two sequential uncached
`go test -race -count=1 ./...` runs both exited 0. Logs and exact exit statuses:
`~/.hermes/cache/scratch/edgewire-2a-verified-{vet,race1,race2}.{log,exit}`.
The new deterministic/cancellation tests also passed 20 race repetitions
(`edgewire-2a-deterministic-repeat`, exit 0). `gofmt -l internal/session
internal/forward` is empty and `git diff --check` passes. Only documentation
changed after these full-suite runs. A successful output filter is never used
as evidence of test success.
