# Lossy reliability: approved spec patches

The owner approved these proposals. Normative adopted rules now live in
`spec/reliability.md`, `spec/wire.md`, `spec/paths.md` and `spec/transport.md`.
The original proposal below is retained as design history; its statements about
pending approval and implementation status are historical, not current gates.
The current follow-up implements negotiated RLC with retained independent rank,
Cauchy partial-close repairs and time-spread repairs. Historical proposal status
below is superseded by the newest `docs/reliability.md` ledger. Cauchy remains
default: short startup success is not evidence of the 0.1% steady-state budget.

These are proposed replacements, not a claim that the signed-off specification
already permits the new format. The candidate implements the Cauchy candidate.
Coordinated cutover only; no XOR negotiation fallback.

## reliability.md 6.1: negotiation and fec2

Replace the mandatory XOR coder with `cauchy`. A Lossy flow MUST echo
`fec:{coder:"cauchy"}`; unsupported coders MUST fail RELIABILITY_UNSUPPORTED.
The Cauchy fec2 datagram is:

```
varint flow_id || kind:u8 || group:u32be || index:u8 || k:u8 || m:u8 || body
kind=0 source, index<k; kind=1 repair, index<m
2<=k<=64, 1<=m<=64; k=0 means unprotected source with index=0 (ignore m)
```

Each source is `length:u16be || application bytes`, padded with zeros to the
maximum shard length in the group. Source packets carry the unprefixed original
application bytes. Arithmetic is GF(256) with polynomial 0x11d. Systematic rows
are the identity; parity row r, column j is `inverse(r XOR (64+j))`, r=0..m-1,
j=0..k-1. Any k of k+m shards suffice. k and m are immutable within a group.
Group sequence comparison remains modulo 2^32. Invalid dimensions, indexes or
inconsistent group metadata MUST be discarded before allocation. Preserve the
32-group receive bound and existing gap-evidence T expiry.

The application maximum MUST reserve 8 header bytes AND 2 repair length bytes,
in addition to the flow-id varint, so protection fits the negotiated DATAGRAM.
Parity and framing MUST NOT be billed; successful application delivery remains
the billing boundary. QUIC wire diagnostics include parity.

### Alternative RLC candidate (not negotiated by this implementation)

```
source: varint flow_id || 0:u8 || source_id:u32be || application bytes
repair: varint flow_id || 1:u8 || window_start:u32be || window_len:u8
        || repair_key:u16be || symbol_size:u16be || coded bytes
```

Use W<=64 contiguous sources; one length-prefixed, padded symbol per message;
RFC 8681 section 3.6 GF(256), DT=15 coefficients, TinyMT32 per RFC 8682 initialized
with repair_key, low-byte nonzero rejection sampling. Source IDs wrap modulo
2^32. Keep at most W source symbols and 2W equations, discard equations referencing
expired sources, and expire delivery gaps T after first later evidence. A repair
ratio accumulator schedules repairs between sources. Rank deficiency requires
another independent repair, never fabricated recovery. This specifies an
EdgeWire adaptation, NOT the FECFRAME packet framing in RFC 8681 section 4.

## wire.md 6.6: flow_stats

Add optional unsigned `loss_runs` and `max_burst`. Traverse source positions in
delivery order at repair/finalization: raw-missing positions extend a run;
originally received positions terminate it. A run continuing across reports is
not a new run. `max_burst` is the maximum run length observed while advancing
positions in the reporting interval. Wholly missing unknown groups cannot provide
an exact run length; report them as lower bounds. `rx` counts unique original
sources at arrival; `lost_raw` at repair/finalization; `lost_final` at give-up.
Receivers SHOULD additionally report original source positions observed so that
raw-loss probability can be estimated without double-counting repaired sources.
Current code retains the existing rx+lost_raw estimator; this denominator and
cross-report run boundary are remaining estimator accuracy work.

## reliability.md 6.3: adaptive coding

Choose k,m jointly, constrained by `(k-1)*mean_interval+jitter <= T` and
`m*max_shard_bytes/(sum_application_bytes) <= O`. Use independent binomial tails
for random loss and a two-state stationary Gilbert-Elliott model inferred from
raw loss probability and mean missing-run length for burst loss. Minimize byte
overhead subject to target residual loss; retain a safety margin for estimation.
Models are predictions, not guarantees: if measured final loss exceeds L, signal
budget_unmet as well as when no feasible model parameters exist. A 250 ms report
interval cannot react faster than its delivery over a high-RTT control stream.
Startup and application pauses MUST NOT be included in a claimed steady-state
loss guarantee. Specify incomplete-group flushing/abandonment before claiming T
for arbitrary source pauses (not yet implemented).

## reliability.md 6.4: O default and admission

Raise default O from 0.5 to 1.0. Parity is unbilled but consumes real bandwidth
and congestion window; applications MAY lower O. Fifty percent overhead cannot
meet all short-window burst budgets at 18% loss. Even O=1 cannot guarantee
L=0.001,T=300 ms at 100 msg/s with mean burst 3; report infeasibility.

Replace the impossible literal arbitrary one-second ratio with explicit trailing
one-second **admission** accounting: parity shard bytes, including two length
bytes, are charged against application source bytes admitted during the preceding
second. No unused credit survives that second. This does not imply the ratio in
every later empty window; delayed parity can outlive its data. Owners must approve
this weaker, implementable contract or choose aligned epochs. Current code uses
trailing admission, not the stronger original contract.

## paths.md: lossy-link liveness (proposal only)

Keep the signed grant as the authorization envelope. For a signed lossy-link
profile the issuer SHOULD choose disconnected_ms >= keepalive_ms*N + srtt,
where N=max(3,ceil(log(1e-4)/log(p))) for independent packet loss estimate p,
clamped to the grant's valid range. At p=0.18 this requests six keepalive
opportunities rather than three. For burst loss use the Markov no-success tail,
not p^N. The issuer MAY sign a 3500 ms disconnected profile at 500 ms keepalive
for 18% independent loss and 600 ms RTT, accepting slower real-failure detection.
Do not silently extend the signed Fast 1500 ms timeout on the device. Live traffic
and idle keepalives must be measured separately; short zero-restart runs are not
proof of a low annual false-restart rate.
