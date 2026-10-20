# Steady FEC follow-up: acceptance remains open

Real QUIC over local pion vnet; seed42, 18% iid/GE3/GE5 packet erasures,
100 messages/s, 256 bytes, L=0.1%, T=300ms, O=100%. Each cell measures 6000
positions after a separate two-second warmup. Same command/filter on pre-headroom
06f7950, headroom 7734269, and repair-horizon source dbe8d34. These sequential
batches had differing concurrent local test load, so single-seed differences are
regression signals, not causal/statistical proof. Raw logs and exact exit files:
`~/.hermes/cache/scratch/ew-v3-remaining/fec-{before,steady,horizon}.*`.
Machine-readable rows: `fec-steady-followup-evidence.json`.

| RTT | Model | Before 06f7950 residual % | Headroom 7734269 residual % | Repair horizon residual % | Horizon overhead % |
|---:|---|---:|---:|---:|---:|
|40|iid|0.000|0.000|0.017|82.09|
|40|GE3|1.367|0.800|0.133|94.10|
|40|GE5|1.450|2.183|0.633|92.30|
|150|iid|0.067|0.000|0.083|83.06|
|150|GE3|0.433|0.300|0.117|93.39|
|150|GE5|1.133|1.267|0.417|94.15|
|300|iid|0.233|0.583|0.433|82.20|
|300|GE3|1.750|3.183|2.133|92.06|
|300|GE5|2.150|2.183|2.733|90.92|

The matched pre-headroom rerun does not reproduce the old 1.30% GE3/300 row:
it gets 1.75%. Headroom's 3.183% is still worse. Do not declare that regression
resolved: the horizon change improves GE3/300 but GE5/300 gets worse.

## Final dependency repeat at RTT300

A three-cell repeat on 1461a64 (new fork plus BBR MTU handling) observed:

| Model | Residual % | Overhead % | Estimated bandwidth B/s | Pacing B/s | Packetization expired |
|---|---:|---:|---:|---:|---:|
|iid|0.883|84.56|64675|89827|112|
|GE3|0.650|92.60|52866|73425|61|
|GE5|1.600|89.39|61158|84942|85|

All still miss L; this repeat is not substituted into the nine-cell before/after
table. It overlapped race validation. Variation between seeded runs demonstrates
that the shared wall-clock scheduler and packet timing matter; it does not prove
an exact headroom regression cause. Successful harness exits assert completion,
not the requested residual SLA.

## Which constraint binds

- The original strongest-block choice maximized source fill within T: k=29/30,
  m=28/29 at 100/s consumed 280–290ms of the 290ms horizon. This left no time
  to interleave repairs, so a whole repair block arrived in one burst. A RED test
  captures k30/m29 needing 570ms for fill plus one-source-interval repair spacing.
- The new selector reserves source AND repair horizon for bursty protection,
  typically k15/m14. Existing delayed-repair interleaving then has about 150ms to
  distribute repairs. No wire change or new coder. At 40/150ms burst residual
  improves substantially and overhead rises from 84–85% to 92–94%.
- Before: 766–940 repair byte-credit vetoes in the burst cells despite average
  overhead below O; after: 17–118. The strict rolling one-second credit is not
  equivalent to a whole-cell cap. Earlier repair bursts expire different source
  credit than later groups; relaxing that limit would violate O in some windows.
- At 300ms: 52–201 QUIC packetization expiries before, 64–171 with the horizon
  patch. Bandwidth veto count is zero in every cell. Packetization/pacing and
  feedback delay, not an independent repair-bandwidth cap, still limit these
  cells. Stronger protection alone does not establish the requested budget.
- Integer parity dimensions plus 2-byte shard lengths limit k15 to m14 under O=1
  (94.06% ideal payload overhead); m15 would exceed 100%. The controller cannot
  simply spend exactly 100% without changing dimensions/coding structure.

**Acceptance is not met.** Only iid40/150 passes L in the horizon batch; GE3/40
and150 narrowly miss, GE5 and all 300ms cells miss. No universal finite-delay
impossibility is claimed. A deeper multi-group/sliding interleaver and a bounded
real-QUIC controller/queue analysis remain necessary before promising L=0.1%.
