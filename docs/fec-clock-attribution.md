# FEC integration clock attribution

`TestFECOverLossyPath` runs the production adaptive Lossy controller, Cauchy
coder, scheduler and real QUIC. Its previous transport was real loopback UDP,
not pion vnet. A historical combined `-run TestFEC -count=50 -race` failed with
288/400 received. That exact natural-load failure was not reproduced here:
unchanged baseline and GOMAXPROCS=1 combined runs both passed 50 repetitions;
two attributed wall-clock combined runs also passed 50 each.

## Reproduction and attribution

The internal-only `Config.lossyTrace` observer records each source message's
submit, admission, QUIC packetization/expiration, raw arrival and ordered FEC
receive times. It does not change wire behavior. `EW_FEC_WALL=1` retains the
original real-socket/wall-clock path and the same >=320/400 delivery, ordered
sequence, nonzero recovery and parity assertions. `EW_FEC_STRESS=1` adds 64
CPU competitors; use GOMAXPROCS=1 to reproduce scheduler starvation.

A pre-clock-change starved run (`fec-starved64.log`) failed with:

- 400 submitted, 215 admitted, 157 packetized, 58 QUIC-expired;
- 185 library admission/deadline drops; only 31 packets intentionally erased;
- 126 received; maximum packetize-to-ordered-receive 980.7 ms;
- 110.45 s wall time to submit a nominal 0.8 s source workload.

A second retained strict run (`fec-wall-attribution-final.log`) independently
failed: 400 submit, 302 admit, 228 packetize, 74 expired, 182 raw arrivals and
182 ordered receives, 98 admission/deadline drops, 46 deliberate erasures,
120.26 s elapsed. It demonstrates losses both before transport and inside QUIC;
there was no extra arrival-to-application delivery loss in that run.

This is **not evidence of a vnet delay or a broken erasure coder**: most missing
messages never left the sender. Lossy's finite latency budget intentionally
expires work when CPU starvation prevents transmission. Eight CPU competitors
instead passed three runs, with all 400 sources packetized and zero expiry,
but ordered-delivery tails reached 363.7 ms. Do not attribute all missing
messages to network loss, nor claim these artificially overloaded observations
prove the exact historical failure's cause.

## Deterministic default, retained strict mode

The default runs in `testing/synctest` over the existing bounded in-memory
packet transport. It still exercises real QUIC and erases the same periodic
packet positions; source cadence, repair pacing, expiry and reorder timers now
share a virtual clock, independent of host CPU scheduling. No production
controller thresholds or delivery assertions were relaxed. Adaptive groups
change size: periodic packet erasure is not exactly one lost source per group.

Three initial virtual runs each submitted/admitted/packetized all 400, delivered
396, recovered 76, lost 4, emitted 186 parity and erased 117 packets. A separate
`-count=10 -cpu=1,4,12 -race` passed all 30 executions. The combined 50-repeat
acceptance runs and full-suite evidence are recorded in sdk-acceptance.md.

Virtual execution also exposed a test collector blocked forever in Flow.Recv
when the bubble ended. Explicitly closing test flows releases it; production
session teardown behavior was not changed in this patch.

Strict wall reproduction:

```sh
EW_FEC_WALL=1 EW_FEC_STRESS=1 GOMAXPROCS=1 \
  go test -race ./internal/session -run '^TestFECOverLossyPath$' -count=1 -v
```

This intentionally overloaded strict mode may fail and must not be reported as
a production high-load acceptance pass. Normal real-QUIC/vnet Lossy measurement
and transport gates remain separate; this harness change does not establish
full loss/latency conformance on every path.
