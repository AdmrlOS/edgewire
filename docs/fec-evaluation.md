# FEC evaluation: 18% loss and high RTT

## Latest FEC implementation follow-up

See [fec-finish.md](fec-finish.md) and [machine-readable evidence](fec-finish-evidence.json)
for first-source protection, pause shortening, repair spreading, negotiated RLC,
and separate 2-second startup / 60-second post-warmup real-QUIC measurements.
The historical status sections below describe earlier snapshots; RLC is now
negotiable but Cauchy remains default. The requested 0.1% steady-state budget
is **not established**: burst cells still exceed it despite protected startup.

## Rank-recovery remeasurement

The repeated coding-isolation run completed 576 rows, exit 0, using the method
below with unchanged seeds/profiles. Raw results are in
[fec-evaluation-rank.csv](fec-evaluation-rank.csv); the original CSV is retained.
Only the RLC deficient-rank subset solver changes this matrix: controller
initialization remains oracle steady-state and no interleaving or pause handling
is simulated. This is not evidence of feedback convergence or production RLC.

For 256-byte messages at 300 ms RTT:

| Profile | Rate | T ms | Original residual % | Rank-subset residual % | Original/new decode ns per source |
|---|---:|---:|---:|---:|---:|
| iid18 | 100 | 150 | 1.10 | 1.10 | 2332 / 5236 |
| iid18 | 100 | 300 | 0.15 | 0.15 | 2375 / 5003 |
| iid18 | 2000 | 150 | 3.85 | 0.25 | 14176 / 35409 |
| iid18 | 2000 | 300 | 3.85 | 0.25 | 15015 / 35325 |
| burst18 mean3 | 100 | 150 | 9.10 | 8.90 | 3159 / 69512 |
| burst18 mean3 | 100 | 300 | 4.50 | 4.10 | 3078 / 53975 |
| burst18 mean3 | 2000 | 150 | 6.95 | 3.55 | 12719 / 49748 |
| burst18 mean3 | 2000 | 300 | 6.95 | 3.55 | 12765 / 47191 |

RLC parity stays 50.39%. In the last row added arrival p99 falls from 19.5 to
17.48 ms. CPU samples are noisy local wall-clock measurements, not statistically
controlled comparisons. Cauchy remains default: adaptive Cauchy still observes
zero failures in this bursty high-rate cell at 83.18% overhead, versus RLC's
3.55%, with stronger MDS recovery guarantees. The improved partial-rank solver
still rebuilds matrices, and its increased CPU does not justify production
negotiation without incremental elimination and bounded rank/eviction fuzzing.

`TestLossEstimatorAttackDecayAndPositionWindows` separately measures immediate
reaction at the first feedback following a 0-to-18% loss step: 250 ms in a
virtual-time 250 ms-report harness, excluding network/control-stream delay.
Empty reports do not imply clean traffic. Burst and loss decay by 1/8 of the
difference per report, rather than retaining a historical maximum indefinitely.

Validation artifacts: `~/.hermes/cache/scratch/edgewire-fec-v3/`. The initial full
race pass succeeded, the second found an existing ACK-pressure test reading timer
state without synchronization; the test now locks state and waits for callbacks,
and its 50-repeat race regression passes. Final vet/race statuses are recorded
separately; no failed run is discarded. Final `go vet ./...` and both sequential
`go test -race -count=1 ./...` runs returned 0, recorded in
`final-{vet,race-1,race-2}.{log,exit}`. `gofmt -l internal/session spec` was empty
and `git diff --check` passed.

## Status and decision

Cauchy systematic Reed-Solomon is the candidate default in this implementation. It is not
an end-to-end acceptance claim: the current QUIC congestion controller is a
binding limit, and low-rate burst budgets remain infeasible at the requested cap.
RLC remains an unnegotiated prototype: its bounded all-unknown solve strategy
loses recovery opportunities under jitter; it needs incremental elimination and
deadline-aware eviction before it can replace the simpler MDS implementation.
XOR remains only as a comparison/legacy helper, not an accepted Lossy coder.

## Method

`EW_FEC_EVAL=1 EW_FEC_RESULTS=<absolute JSONL path> go test ./internal/session
-run ^TestFECEvaluation$ -count=1` runs actual Go encoders/decoders over symbol
erasures. This is an infinite-capacity event simulation, not a QUIC CC bypass.
All 576 combinations completed: 16 profiles, 2 rates, 2 sizes, 2 budgets plus
the third budget on 600 ms RTT only, and 4 coding policies. Full raw table:
[`fec-evaluation.csv`](fec-evaluation.csv). Each row sends at least 2000 symbols
(block runs round up to a complete group). One deterministic erasure seed (42)
and jitter/content seed (7); insufficient samples to validate a 0.1% SLA.
Profiles: 5%,10%,18% Bernoulli, and 18% Gilbert-Elliott mean burst 3, each with
40/150/300/600 ms RTT and uniform +/-5 ms simulated jitter. Original sources
go immediately; block repairs at the last source; RLC repairs every 2 sources
covering the last 32, bounded decoder retention 64. RLC uses RFC8681 DT=15 and
RFC8682 TinyMT32 (validated against its published first outputs). Arithmetic is
in-repo GF(256)/0x11d; no dependencies were added.

Fixed Cauchy uses ~60% parity, k bounded to half T at the offered rate, max 32.
Adaptive Cauchy uses the real controller initialized with the true profile loss
and burstiness (oracle steady state, NOT feedback convergence); O=1, 10 ms
jitter reserve, L/4 predictive margin. Its loss calculation is binomial for iid
and exact two-state dynamic programming for bursts. Tables report recovered
or original arrival within T excluding baseline one-way delay. They do not
model in-order receiver head-of-line latency. CPU is wall-clock time around
actual Encode/Reconstruct or RLC operations, per submitted source, and excludes
controller selection, allocations outside coding calls, and transport. Treat
it as a local comparative sample, not a production CPU budget.

## Isolated coding results: 256 bytes, 300 ms RTT

| Profile | Rate | L / T ms | Coder | k/m or W | Residual % | Parity % | Added p50/p99 ms | Encode/decode ns/msg |
|---|---:|---|---|---|---:|---:|---|---|
| random18-rtt300 | 100 | 0.01 / 150 | xor | 3/1 | 8.546 | 33.59 | 0.2/23.3 | 116/68 |
| random18-rtt300 | 100 | 0.01 / 150 | cauchy | 7/5 | 0.749 | 71.99 | 0.9/60.7 | 1305/561 |
| random18-rtt300 | 100 | 0.01 / 150 | cauchy-adaptive | 14/9 | 0.000 | 64.79 | 1.0/127.0 | 2288/1440 |
| random18-rtt300 | 100 | 0.01 / 150 | rlc | 32 | 1.100 | 50.39 | 0.0/88.8 | 2851/2332 |
| random18-rtt300 | 100 | 0.001 / 300 | xor | 3/1 | 8.546 | 33.59 | 0.2/23.3 | 88/37 |
| random18-rtt300 | 100 | 0.001 / 300 | cauchy | 15/9 | 0.647 | 60.47 | 0.9/137.2 | 2239/1435 |
| random18-rtt300 | 100 | 0.001 / 300 | cauchy-adaptive | 29/17 | 0.000 | 59.08 | 1.0/268.4 | 4156/4133 |
| random18-rtt300 | 100 | 0.001 / 300 | rlc | 32 | 0.150 | 50.39 | 0.1/144.9 | 2722/2375 |
| random18-rtt300 | 2000 | 0.01 / 150 | xor | 3/1 | 8.546 | 33.59 | 0.3/5.2 | 78/42 |
| random18-rtt300 | 2000 | 0.01 / 150 | cauchy | 32/20 | 0.000 | 62.99 | 0.9/15.5 | 5079/9419 |
| random18-rtt300 | 2000 | 0.01 / 150 | cauchy-adaptive | 62/24 | 0.880 | 39.01 | 1.0/30.2 | 5911/22376 |
| random18-rtt300 | 2000 | 0.01 / 150 | rlc | 32 | 3.850 | 50.39 | 0.5/20.1 | 2736/14176 |
| random18-rtt300 | 2000 | 0.001 / 300 | xor | 3/1 | 8.546 | 33.59 | 0.3/5.2 | 110/66 |
| random18-rtt300 | 2000 | 0.001 / 300 | cauchy | 32/20 | 0.000 | 62.99 | 0.9/15.5 | 4949/9448 |
| random18-rtt300 | 2000 | 0.001 / 300 | cauchy-adaptive | 64/29 | 0.000 | 45.67 | 1.0/31.3 | 7318/25322 |
| random18-rtt300 | 2000 | 0.001 / 300 | rlc | 32 | 3.850 | 50.39 | 0.5/20.1 | 2891/15015 |
| burst18-rtt300 | 100 | 0.01 / 150 | xor | 3/1 | 16.142 | 33.59 | -0.2/21.7 | 95/43 |
| burst18-rtt300 | 100 | 0.01 / 150 | cauchy | 7/5 | 7.692 | 71.99 | 0.5/61.1 | 1254/433 |
| burst18-rtt300 | 100 | 0.01 / 150 | cauchy-adaptive | 15/14 | 1.642 | 94.06 | 1.1/135.3 | 3458/1615 |
| burst18-rtt300 | 100 | 0.01 / 150 | rlc | 32 | 9.100 | 50.39 | -0.2/114.3 | 2774/3159 |
| burst18-rtt300 | 100 | 0.001 / 300 | xor | 3/1 | 16.142 | 33.59 | -0.2/21.7 | 81/32 |
| burst18-rtt300 | 100 | 0.001 / 300 | cauchy | 15/9 | 3.632 | 60.47 | 0.7/138.3 | 2281/1338 |
| burst18-rtt300 | 100 | 0.001 / 300 | cauchy-adaptive | 30/29 | 1.095 | 97.42 | 1.1/276.2 | 7210/4496 |
| burst18-rtt300 | 100 | 0.001 / 300 | rlc | 32 | 4.500 | 50.39 | 0.0/232.7 | 2999/3078 |
| burst18-rtt300 | 2000 | 0.01 / 150 | xor | 3/1 | 16.142 | 33.59 | -0.2/4.9 | 77/39 |
| burst18-rtt300 | 2000 | 0.01 / 150 | cauchy | 32/20 | 3.423 | 62.99 | 0.8/15.3 | 5068/8798 |
| burst18-rtt300 | 2000 | 0.01 / 150 | cauchy-adaptive | 64/41 | 0.000 | 64.56 | 1.1/30.0 | 10448/27161 |
| burst18-rtt300 | 2000 | 0.01 / 150 | rlc | 32 | 6.950 | 50.39 | 0.4/19.5 | 2794/12719 |
| burst18-rtt300 | 2000 | 0.001 / 300 | xor | 3/1 | 16.142 | 33.59 | -0.2/4.9 | 112/51 |
| burst18-rtt300 | 2000 | 0.001 / 300 | cauchy | 32/20 | 3.423 | 62.99 | 0.8/15.3 | 4921/8780 |
| burst18-rtt300 | 2000 | 0.001 / 300 | cauchy-adaptive | 63/52 | 0.000 | 83.18 | 1.0/29.3 | 13336/27163 |
| burst18-rtt300 | 2000 | 0.001 / 300 | rlc | 32 | 6.950 | 50.39 | 0.4/19.5 | 2684/12765 |

## Interpretation

Multi-parity MDS eliminates the single-erasure XOR ceiling. In the sampled
adaptive 18% iid cases, residual falls below 1%; for 0.1% the small sample is
not statistical proof even where it observes zero failures. Bursty 100 msg/s
fails the requested budgets despite nearly 100% parity; the controller must
surface budget_unmet, not pretend that a code choice can beat the cap/time bound.
At 2000 msg/s the larger group fits within T and burst resilience improves.
RLC repairs earlier than a long block when missing equations remain solvable,
but the current prototype does not justify the complexity of production sliding
Gaussian elimination. A SIMD-optimized package such as klauspost/reedsolomon
could improve Cauchy CPU; adding it requires owner approval.

## Real QUIC/vnet (unlimited-capacity link, current congestion controller)

`EW_MEASURE_LOSSY=1 go test ./internal/session -run TestLossyMeasurements -v`
now supports the same profiles. Delay/jitter are in the vnet router, with a
65536-chunk queue and no rate limit, so congestion from low link capacity is
absent. QUIC still interprets erasures as congestion. Only the subset below
was run; the full transport matrix, XOR/RLC transport integration, and an
explicit rate-limited link comparison remain unmeasured. Do not label the
symbol simulation a second QUIC CC run.

| Run | Delivered/sent | Residual % | Parity % | Added p50/p99 ms | Elapsed s | QUIC lost |
|---|---:|---:|---:|---|---:|---:|
| r100/b256/random18-rtt150/L10000T150O1000000 | 182/200 | 9.000 | 47.87 | 145.444/911.594 | 3.451 | 56 |
| r100/b256/burst18-rtt150/L10000T150O1000000 | 171/200 | 14.500 | 46.86 | 140.466/427.657 | 2.825 | 48 |
| r100/b256/random18-rtt600/L10000T150O1000000 | 167/200 | 16.500 | 32.75 | 135.297/598.731 | 2.786 | 43 |
| r2000/b256/random18-rtt150/L10000T150O1000000 | 821/4000 | 79.475 | 10.51 | 335.307/933.407 | 67.534 | 816 |
| r2000/b256/burst18-rtt150/L10000T150O1000000 | 824/4000 | 79.400 | 17.51 | 311.154/1906.694 | 57.392 | 920 |
| r2000/b256/random18-rtt600/L10000T150O1000000 | 394/4000 | 90.150 | 1.34 | 544.412/2677.730 | 261.930 | 711 |

Latency here includes scheduler/controller time and receiver ordering, unlike
symbol-only arrival latency. Two-second submissions at nominal 2000 msg/s take
tens of seconds and deliver only a fraction. The unlimited link rules out link
capacity as the cause; random-loss congestion response and the bounded library
scheduler dominate. These runs have no qlog/cwnd decomposition, so the separate
contribution of Cubic versus sender queue admission is not yet quantified.
Changing congestion control is explicitly outside this branch task.

## Fast and Reliable at 18% iid loss

```
lossy_measure_test.go:51: FAST rtt_ms=150 traffic=false seconds=30 client_restarts=0 device_restarts=0
lossy_measure_test.go:51: FAST rtt_ms=150 traffic=true seconds=30 client_restarts=0 device_restarts=0
lossy_measure_test.go:51: FAST rtt_ms=600 traffic=false seconds=30 client_restarts=1 device_restarts=1
lossy_measure_test.go:51: FAST rtt_ms=600 traffic=true seconds=30 client_restarts=0 device_restarts=0
```

```
reliable_loss_measure_test.go:62: RELIABLE rtt_ms=150 bytes=167353 seconds=5.001 goodput_bps=267719
reliable_loss_measure_test.go:62: RELIABLE rtt_ms=600 bytes=98304 seconds=5.002 goodput_bps=157221
```

Fast runs observe 30 seconds per profile, not a false-restart-rate confidence
bound. vnet logs mDNS bind warnings on its synthetic addresses; no physical
cellular/satellite hardware was tested.

## Validation

At code commit `cf1c4ef`, `go vet ./...` and two sequential
`go test -race -count=1 ./...` runs exited 0. Exact output/status:
`~/.hermes/cache/scratch/edgewire-fec/final-{vet,race-1,race-2}.{log,exit}`.
`gofmt -l internal/session internal/path internal/testkit spec` was empty and
`git diff --check` passed. Cauchy fuzz: 403791 executions in 15 seconds, exit 0.
The isolated evaluation Go test passed (576 rows), Fast measurement Go test
passed, and all six QUIC measurement subtests passed (401.908 seconds total).
Their initial zsh wrappers mistakenly assigned the read-only variable `status`
after the test, so those wrappers exited 1 and did not write status files;
the retained Go logs contain PASS, but no missing exit file is represented as
recorded success. Final vet/race/fuzz and Reliable wrappers use `result` and
have real zero status files. This shell mistake did not alter the measurements.

## Remaining acceptance work

- Incremental RLC elimination/rank fuzzing and a common streaming coder seam.
- Full real-QUIC measurement matrix and capacity-limited versus high-capacity comparison.
- Controller CPU and cross-window burst counter confidence/convergence.
- Incomplete source-group pause flushing and exact latency-bound semantics.
- Resolve arbitrary-window overhead impossibility in the proposed spec patch.
- Cross-language wire-vector decoder checks and owner spec approval.
- No device/backend/CLI consumer source sync or deployment is included.
