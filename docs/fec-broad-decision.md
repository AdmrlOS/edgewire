# Broad coder decision and feasibility (local coding isolation)

Cauchy remains the default; `WithFECCoder("rlc")` remains additive and optional.
RLC's latency advantage is real in this model, but its burst-loss residual is
not uniformly better. Neither coder establishes the requested end-to-end SLA.
At1000/s and18% loss, Cauchy observed zero GE3/GE5 residual versus
RLC.025%/.037%; at100/s18%GE5, Cauchy1.033% versus RLC1.103%.
RLC wins100/s18%GE3 (.170% versus.253%) and lowers p99 from282ms
to142ms, but does not bring either coder under.1% there. At1000/s18%GE5,
RLC lowers p50/p99 from72/166ms to0/71ms. Total measured encode+decode
wall cost is39us/source versus68us for Cauchy in that cell; these are noisy
harness timings, not isolated CPU profiles. This supports keeping RLC optional,
not selecting it as uniformly stronger burst protection.

## Method and interpretation

Complete [aggregated steady tables](fec-broad-tables.md),
[raw2880-row JSONL](fec-broad-raw.jsonl), and
[machine-readable summary](fec-broad-evidence.json) retain all cells and seeds.

`TestFECBroad`: 100/1000 sources/s, 256/1100 B, RTT40/150/300/600 ms,
5/10/18% iid or stationary GE mean bursts3/5, five seeds, both coders,
2-second startup followed by60-second steady positions. L=.001,T=300ms,O=1.
Oracle loss/rate/burst inputs, deterministic packet erasures, no real QUIC,
no feedback fitting, bottleneck, jitter or transport queue. RTT only shifts
arrival timestamps; these RTT rows do NOT independently test feedback latency.
Ordered delivery delay excludes nominal propagation. Percentiles in summary
are means of per-cell percentiles, not pooled quantiles. Encode/decode wall
nanoseconds per source include harness overhead; they are NOT process CPU
profiles, and overlapping validation makes timing noisy.

The original artifact exited143 with1494/2880 rows, not a complete baseline.
The resumable harness preserves those rows and fills missing cells. The final
machine-readable evidence records counts and aggregated tables separately.

## Why O=1 is not a guarantee

A repair symbol includes a two-byte length prefix, so m<=floor(k*size/(size+2));
O=1 cannot buy a full repair per source. At100 sources/s,T300 minus10ms reserve
limits k<=30. GE bursts correlate systematic and nearby repair losses; spacing
repairs within the remaining T helps but is NOT independent interleaving lanes.
At k30, fill already consumes290ms, leaving essentially no spacing headroom.
At1000/s, k<=64 is the implementation ceiling, not a fundamental T ceiling.

The existing burst-aware source-erasure-mass DP accounts for burst length;
measured underestimation and controller mismatch can still leave headroom
unused. Finalized observed failure now selects the strongest admissible k/m,
even when the fitted model claims its cheaper choice meets the target. It keeps
the byte cap and latency reserve, and propagates `budget_unmet`. This is a
controller correction, not proof of residual convergence. No new interleave
wire format or unconstrained repair traffic was introduced.

## Ideal contiguous MDS-block feasibility

Exact iid binomial and stationary GE two-state erased-source-mass DP,
best k<=min(64,1+floor(290ms/interval)), m constrained by O=1.
Both sizes yield the same maximum m=k-1. Values below are percent residual.

| Loss | Model | 100/s best ideal block % | 1000/s best ideal block % |
|---:|---|---:|---:|
|5%|iid|<.000001|<.000001|
|5%|GE3|.002197|.000000402|
|5%|GE5|.071381|.000554|
|10%|iid|<.000001|<.000001|
|10%|GE3|.018046|.0000245|
|10%|GE5|.274726|.006420|
|18%|iid|.000000548|<.000001|
|18%|GE3|.175897|.002153|
|18%|GE5|1.149548|.091240|

Thus100/s GE5 at10%, and GE3/GE5 at18%, cannot meet.1% with
even an ideal **contiguous block code under these k/m limits**. `budget_unmet`
is appropriate there. All other cells are block-model feasible; observed
shortfalls there point to controller/model/scheduling/rank/finite-sample issues,
not a capacity impossibility. The1000/s18%GE5 cell barely fits, with little margin.

These are NOT universal impossibility bounds for every causal sliding or
interleaved code. At all tested losses the asymptotic erasure capacity allows
rate1/2: minimum repair/source overhead p/(1-p) is5.263%,11.111%,21.951%.
O=1 alone therefore proves **no cell impossible for an arbitrary ideal code**.
A finite-delay converse requires a defined packet timing/rate cap and causal
code family; the configured source rate and trailing byte cap do not specify
one. Calling every block-model-unmet cell information-theoretically impossible
would be incorrect. Bursts have unbounded tails, so zero loss is never guaranteed.

## Robustness

Native `testing.F` targets exercise retained state across malformed/truncated,
reordered, duplicate and wraparound RLC equations and partial-close frames.
The saved empty-repair input makes old RLC propagation loop forever: a nil
recovered body is repeatedly treated as unknown. Rejecting bodies shorter than
the two-byte shard prefix terminates this path before state mutation. The exact
input is retained as a regression corpus; an old-source overlay times out,
while the fixed source passes. Both targets ran180seconds with four workers.

No deployment, consumer sync, dependency change, coder-default or public API
change. Long-run real-QUIC budget convergence remains open.
