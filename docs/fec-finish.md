# FEC follow-up: local results

Current follow-up: [steady before/after and binding constraints](fec-steady-followup.md).
A repair-horizon fix spends more admissible burst protection at 40/150ms, but
real-QUIC 0.1% steady acceptance remains open, especially at RTT300. Historical
tables below are not the current acceptance result.

## Broad comparison and robustness follow-up

Cauchy remains default: RLC reduces ordered-delivery delay but does not
consistently improve burst-loss residual. See [broad decision and feasibility](fec-broad-decision.md)
and `fec-broad-evidence.json` for the completed matrix, timing caveats and tables.
Observed finalized budget failure now uses the strongest admissible protection,
not a cheaper fitted-model success. Empty/truncated RLC repairs are rejected;
the retained fuzz corpus reproduces an infinite loop on the old source.

Both native fuzz targets ran three minutes (RLC 8,783,680 executions;
partial-close 7,805,238), exit0/0. Frozen-source sequential uncached full race
suites exit0/0, vet including examples exit0, combined FEC race count50 exit0.
Fast a/b/s produced30 rows,30 recovered,0 died. New logs: scratch `fec-v3-*`.

Feasibility is conditional:100/s10%GE5 and18%GE3/GE5 miss.1% even for
ideal contiguous MDS blocks within the current T/k/O bounds; this is NOT a
universal impossibility claim for arbitrary sliding/interleaved codes. O=1 is
above the asymptotic capacity floor in every tested cell. Real-QUIC steady
residual acceptance and a universal finite-delay converse remain open.

The earlier evidence below is historical and has not been relabelled acceptance.

## Implementation

- First source protected using the existing 18%/mean-burst-3 prior plus a conservative 10ms initial source interval. Fast attack already applied at first report; regression tests preserve it.
- Cauchy repairs are spread over time from the estimated burst length and remaining T. Originals are not blocked; delayed repairs recheck expiring admission credit.
- Inactivity min(20ms,T/4) closes partial groups via kind=2, actual count and virtual zero shortening. k/m remain immutable; virtual positions are neither delivered nor billed. Flow shutdown stops pause timers.
- Optional negotiated `fec.coder=rlc`, RFC8681/TinyMT32 GF256 coefficients, retained independent reduced pivots, adaptive repair ratio and a latency-bounded window. Additive public `WithFECCoder`; Cauchy remains default.

## Method and limits

Actual QUIC, local pion vnet, unlimited link capacity, 18% iid or stationary Gilbert-Elliott erasures (mean burst 3/5), +/-5ms jitter. 100 messages/s,256 bytes,L=0.001,T=300ms,O=1; seed42. Startup cells send 200 positions. Steady cells send 6000 measured positions AFTER 2 seconds warmup, excluding warmup delivery and parity counts. Historical 60-second-from-open rows are retained separately in JSON. Latency is ordered application delivery minus nominal one-way propagation, not wire-time expiry. Some cells overlapped race validation: host timing is noisy. These are observations, not enforced SLA gates or statistical confidence bounds.

| RTT ms | Loss model | Startup residual % | Steady residual % | Steady overhead % | Steady added p50/p99 ms |
|---:|---|---:|---:|---:|---|
| 40 | iid | 0.000 | 0.000 | 80.91 | 97.60/278.25 |
| 40 | GE mean3 | 0.000 | 1.133 | 85.24 | 81.63/285.53 |
| 40 | GE mean5 | 0.000 | 1.700 | 85.23 | 46.36/286.25 |
| 150 | iid | 0.000 | 0.083 | 78.84 | 103.85/283.12 |
| 150 | GE mean3 | 0.000 | 1.250 | 84.77 | 76.13/290.41 |
| 150 | GE mean5 | 0.000 | 1.083 | 84.87 | 46.03/283.88 |
| 300 | iid | 0.000 | 0.650 | 80.15 | 105.08/302.40 |
| 300 | GE mean3 | 0.000 | 1.300 | 84.27 | 95.59/303.17 |
| 300 | GE mean5 | 0.000 | 2.367 | 84.15 | 64.83/304.44 |

All startup cells observed zero residual, but 200 samples cannot validate 0.1%. Several 60-second burst cells still exceed L: this is **not full reliability-budget acceptance**. Interleaving does not turn an infeasible cap/latency budget into a guarantee.

### Optional RLC at 300ms RTT

| Loss model | Startup residual % | Steady residual % | Steady overhead % | Added p50/p99 ms |
|---|---:|---:|---:|---|
| iid | 0.000 | 0.367 | 83.80 | 4.21/294.73 |
| GE mean3 | 0.000 | 0.567 | 96.18 | 5.54/286.77 |
| GE mean5 | 0.000 | 0.900 | 97.30 | 5.59/300.29 |

RLC lowers median repair delay in these cells but still misses the requested steady residual budget; no default switch is justified. RLC 40/150ms, high-rate and multiple-seed acceptance remain unmeasured.

## Validation

- Two sequential uncached full `go test -race -count=1 ./...`: exit0/0 (`fec-final-race-{1,2}`).
- `go vet ./... ./examples/...`: exit0; vector regeneration followed by verifying spec test: exit0; gofmt empty, diff check clean.
- Combined FEC/Cauchy/MDS/RLC/Lossy race count50: earlier and final-source batches exit0 (`fec-final-repeat`).
- Fast failover a/b/s,5 repetitions x zero/real latency:30 rows,30 recovered,0 died.
- Scratch logs and exit files: `~/.hermes/cache/scratch/fec-*`. Machine-readable measurements: `fec-finish-evidence.json`.

No consumers synchronized, no dependencies added, no lab traffic or deployment. Public APIs additive; partial-close fec2 wire requires updated peers. Remaining work is steady residual-budget acceptance, broader RLC measurement, adversarial fuzzing, CPU profiling and proof of arbitrary-pause latency under infeasible overhead caps.
