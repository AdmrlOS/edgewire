# Deadline measurements after queue/ACK fixes

Implementation commit `089a39b` (later `4fb6e23` only cancels queued packets on flow close; it does not alter these open-flow measurements). 256-byte messages, two seconds of fixed-rate submissions per cell. The vnet has **no bandwidth limiter**: physical capacity is already above offered load; congestion here is QUIC congestion-window pressure caused by independent random packet loss, not a configured 4 Mbit/s bottleneck. Offered payload is 4.096 Mbit/s at 2000 msg/s. Random loss is unseeded; these are observations, not reproducible thresholds.

Commands (both exit 0):
```sh
EW_MEASURE_DEADLINE=1 QLOGDIR=<scratch>/edgewire-2a-qlog-089a39b go test ./internal/session -run TestDeadlineMeasurements -v -count=1
EW_MEASURE_DEADLINE=1 EW_MEASURE_LOW_RTT=1 QLOGDIR=<scratch>/edgewire-2a-qlog-low-089a39b go test ./internal/session -run 'TestDeadlineMeasurements/(stream|datagram)/2000/(50|150|500)/(1|5|10)$' -v -count=1
```

Logs and `.exit` files: `~/.hermes/cache/scratch/edgewire-2a-measure-{,low-}089a39b.*`. The two measurement matrices ran sequentially; the full 40 ms matrix did not overlap race suites. A short targeted race run overlapped the tail of the 2 ms diagnostic, so that table is supporting evidence rather than threshold calibration. JSON includes QUIC counters and per-cell qlog paths.

## 40 ms RTT: full matrix

| Transport | msg/s | D ms | Loss % | Delivered | p50 ms | p99 ms | cwnd median B | in-flight median B |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| stream | 100 | 50 | 0 | 200/200 | 20.118 | 20.331 | 38400 | 1354 |
| stream | 100 | 50 | 1 | 198/200 | 20.126 | 20.351 | 26880.0 | 1529.0 |
| stream | 100 | 50 | 5 | 194/200 | 20.121 | 20.319 | 6000.0 | 1506.0 |
| stream | 100 | 50 | 10 | 178/200 | 20.128 | 65.343 | 5175 | 1526 |
| stream | 100 | 150 | 0 | 200/200 | 20.076 | 20.264 | 38400 | 1520 |
| stream | 100 | 150 | 1 | 200/200 | 20.118 | 20.429 | 26880 | 1497 |
| stream | 100 | 150 | 5 | 200/200 | 20.053 | 70.137 | 6400.0 | 1529.0 |
| stream | 100 | 150 | 10 | 200/200 | 20.128 | 80.186 | 5680 | 1513 |
| stream | 100 | 500 | 0 | 200/200 | 20.082 | 20.769 | 38400.0 | 1390.5 |
| stream | 100 | 500 | 1 | 200/200 | 20.149 | 24.679 | 26880 | 1450 |
| stream | 100 | 500 | 5 | 200/200 | 20.091 | 70.148 | 6453 | 1490 |
| stream | 100 | 500 | 10 | 200/200 | 20.029 | 120.054 | 5319 | 1583 |
| stream | 2000 | 50 | 0 | 4000/4000 | 20.022 | 20.123 | 58800 | 25804 |
| stream | 2000 | 50 | 1 | 3197/4000 | 26.131 | 69.859 | 24322.0 | 23429.5 |
| stream | 2000 | 50 | 5 | 1782/4000 | 60.339 | 70.008 | 11046.0 | 8918.5 |
| stream | 2000 | 50 | 10 | 1043/4000 | 65.160 | 70.134 | 6607 | 5563 |
| stream | 2000 | 150 | 0 | 4000/4000 | 20.023 | 20.138 | 52800.0 | 25819.0 |
| stream | 2000 | 150 | 1 | 4000/4000 | 59.815 | 96.972 | 21883.0 | 20887.0 |
| stream | 2000 | 150 | 5 | 1931/4000 | 157.537 | 169.958 | 10896.0 | 8752.0 |
| stream | 2000 | 150 | 10 | 1219/4000 | 163.378 | 170.043 | 6486 | 5521 |
| stream | 2000 | 500 | 0 | 4000/4000 | 20.020 | 20.066 | 52800.0 | 25762.0 |
| stream | 2000 | 500 | 1 | 3876/4000 | 33.733 | 514.815 | 25824 | 23345 |
| stream | 2000 | 500 | 5 | 1865/4000 | 504.328 | 519.854 | 9453.0 | 7547.0 |
| stream | 2000 | 500 | 10 | 1109/4000 | 217.511 | 520.015 | 6535.0 | 5528.5 |
| datagram | 100 | 50 | 0 | 200/200 | 20.027 | 20.676 | 38400 | 1460 |
| datagram | 100 | 50 | 1 | 200/200 | 20.020 | 20.035 | 38400.0 | 1460.0 |
| datagram | 100 | 50 | 5 | 192/200 | 20.023 | 20.139 | 18816.0 | 1460.0 |
| datagram | 100 | 50 | 10 | 175/200 | 20.028 | 20.092 | 5844 | 1460 |
| datagram | 100 | 150 | 0 | 200/200 | 20.021 | 20.038 | 38400.0 | 1460.0 |
| datagram | 100 | 150 | 1 | 200/200 | 20.023 | 20.126 | 26880 | 1460 |
| datagram | 100 | 150 | 5 | 200/200 | 20.027 | 70.945 | 18816 | 1460 |
| datagram | 100 | 150 | 10 | 200/200 | 20.026 | 85.953 | 6453.0 | 1752.0 |
| datagram | 100 | 500 | 0 | 200/200 | 20.066 | 20.260 | 38400.0 | 1460.0 |
| datagram | 100 | 500 | 1 | 200/200 | 20.025 | 70.951 | 18816 | 1460 |
| datagram | 100 | 500 | 5 | 200/200 | 20.033 | 70.916 | 18816 | 1752 |
| datagram | 100 | 500 | 10 | 200/200 | 20.049 | 86.954 | 5717.0 | 1752.0 |
| datagram | 2000 | 50 | 0 | 4000/4000 | 20.021 | 22.600 | 49200 | 23652 |
| datagram | 2000 | 50 | 1 | 3535/4000 | 61.592 | 101.427 | 20727.0 | 19856.0 |
| datagram | 2000 | 50 | 5 | 1672/4000 | 100.778 | 210.964 | 10024.0 | 7307.0 |
| datagram | 2000 | 50 | 10 | 1035/4000 | 120.751 | 225.328 | 5880.0 | 3796.0 |
| datagram | 2000 | 150 | 0 | 4000/4000 | 20.019 | 20.293 | 51600.0 | 23652.0 |
| datagram | 2000 | 150 | 1 | 3235/4000 | 177.138 | 205.813 | 19036.0 | 17822.0 |
| datagram | 2000 | 150 | 5 | 1281/4000 | 208.780 | 309.459 | 7437.0 | 5548.0 |
| datagram | 2000 | 150 | 10 | 1004/4000 | 235.245 | 323.196 | 6235 | 4380 |
| datagram | 2000 | 500 | 0 | 4000/4000 | 20.019 | 21.769 | 49200.0 | 23652.0 |
| datagram | 2000 | 500 | 1 | 3303/4000 | 513.443 | 555.250 | 21343 | 19856 |
| datagram | 2000 | 500 | 5 | 1507/4000 | 552.830 | 632.097 | 8668 | 6716 |
| datagram | 2000 | 500 | 10 | 1214/4000 | 555.214 | 675.468 | 7415.0 | 5256.0 |

## 2 ms RTT: reduced congestion pressure, same unlimited link

This is a distinct RTT diagnostic, **not** an unchanged-RTT experiment with congestion control disabled. Increasing link bandwidth cannot remove random-loss congestion response on an already unlimited link.

| Transport | msg/s | D ms | Loss % | Delivered | p50 ms | p99 ms | cwnd median B | in-flight median B |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| stream | 2000 | 50 | 1 | 4000/4000 | 1.038 | 19.692 | 5654.0 | 1547.0 |
| stream | 2000 | 50 | 5 | 4000/4000 | 1.037 | 3.614 | 5362.0 | 1559.0 |
| stream | 2000 | 50 | 10 | 4000/4000 | 1.032 | 4.114 | 4327 | 1579 |
| stream | 2000 | 150 | 1 | 4000/4000 | 1.021 | 3.539 | 5662 | 1564 |
| stream | 2000 | 150 | 5 | 4000/4000 | 1.023 | 3.584 | 5526 | 1569 |
| stream | 2000 | 150 | 10 | 4000/4000 | 1.020 | 4.056 | 4350 | 1593 |
| stream | 2000 | 500 | 1 | 4000/4000 | 1.020 | 3.307 | 5824.0 | 1554.0 |
| stream | 2000 | 500 | 5 | 4000/4000 | 1.022 | 5.583 | 5428 | 1564 |
| stream | 2000 | 500 | 10 | 4000/4000 | 1.020 | 5.693 | 4286 | 1590 |
| datagram | 2000 | 50 | 1 | 4000/4000 | 1.018 | 13.421 | 6453.0 | 1460.0 |
| datagram | 2000 | 50 | 5 | 3999/4000 | 1.017 | 13.981 | 5823 | 1460 |
| datagram | 2000 | 50 | 10 | 3998/4000 | 1.019 | 32.472 | 4681 | 1752 |
| datagram | 2000 | 150 | 1 | 4000/4000 | 1.053 | 96.434 | 7718 | 1752 |
| datagram | 2000 | 150 | 5 | 4000/4000 | 1.092 | 14.848 | 5744 | 1460 |
| datagram | 2000 | 150 | 10 | 3877/4000 | 1.031 | 159.345 | 5193.0 | 2044.0 |
| datagram | 2000 | 500 | 1 | 4000/4000 | 1.018 | 13.458 | 6398.0 | 1460.0 |
| datagram | 2000 | 500 | 5 | 4000/4000 | 1.018 | 13.954 | 5766 | 1460 |
| datagram | 2000 | 500 | 10 | 4000/4000 | 1.017 | 32.448 | 4671.0 | 1752.0 |

## Congestion and late delivery: root cause

`TestDeadlineCongestionResidueBound` uses real QUIC inside `testing/synctest`, blackholes the path to induce congestion, then restores it after all library deadlines. It observed 29 late deliveries after a >1 second stall, with zero late library Add completions; all fit the permitted 32+1 residue. `TestDeadlineQueueCongestionExpiresBeforeFirstOrRetrySend` separately proves expired first/retry packets behind a blocked Add never reach QUIC. These tests disprove a fixed ~20 ms residue bound. A 32-frame buffer at full 4 Mbit/s drains quickly, but the actual congestion controller can pause it arbitrarily.

The pinned quic-go `SendDatagram` copies a frame then blocks in `datagramQueue.Add` when its 32 slots fill. There is no context/deadline/cancellation argument; queued frames are not rechecked against D at QUIC packetization. A library-side check cannot retract these frames. Retransmissions/ACKs compete in the same congestion budget. Stream p99 near D+20 ms is consistent with pre-deadline data plus one-way propagation; it is not itself evidence of retransmission after reset.

The fixed bugs were uncancelled library-queued retries after ACK/expiry, duplicate queued retries, and retry backoff advancing repeatedly without a transmission (deterministic red test reached an approximately 114-year interval). Submission-time auto selection, ACK coalescing/pressure retry and application overload wait are also corrected. They do not eliminate uncancellable downstream residence.

QUIC `ConnectionStats` exposes RTT and byte/packet loss counters, **not** cwnd or bytes in flight. `QLOGDIR` now enables upstream qlog metrics; table medians are event-sampled (300–2100 ms after connection creation, not time-weighted), carrying forward omitted unchanged metrics. They are diagnostics, not a precise stationary throughput model.

For scale only, a Reno/Mathis approximation is T ~= 1.22*MSS/(RTT*sqrt(p)). With MSS=1200 bytes and RTT=40 ms:
- p=1%: 2.928 Mbit/s versus 4.096 Mbit/s offered payload (before QUIC headers/retries).
- p=5%: 1.309 Mbit/s versus 4.096 Mbit/s offered payload (before QUIC headers/retries).
- p=10%: 0.926 Mbit/s versus 4.096 Mbit/s offered payload (before QUIC headers/retries).

quic-go uses Cubic by default, so these Reno numbers are not predictions of this two-second startup/expiry workload. The qlog measurements are the evidence; actual packetization, Cubic history, ACK loss, duplicate retries and expiry alter throughput.

For D=500 ms datagrams at 2000 msg/s, delivery at 40 ms RTT falls from 4000/4000 (no loss) to 3303/4000, 1507/4000 and 1214/4000 at 1%, 5% and 10% loss. At 10%, qlog's median cwnd is 7415 bytes: cwnd/40 ms is only about 1.483 Mbit/s before packet/header/retry costs, below the 4.096 Mbit/s offered payload. The cell sent 462479 QUIC bytes over 2.700 seconds (1.370 Mbit/s including handshake and final drain); 152/1709 packets were declared lost. These are directly observed counters, not a claim of a steady-state application throughput formula. At 2 ms RTT the same D=500 cells all deliver 4000/4000; even a median 4671-byte cwnd at 10% corresponds to about 18.684 Mbit/s of cwnd/RTT scale. Lowering link loss or RTT differs from simply increasing physical capacity.

## Status / remaining acceptance

Phase 2a remains **incomplete**. Strict no-wire-transmit-after-D requires an expiry-aware/cancellable quic-go send/packetization API (and stream ACK-completion visibility for exact expiry counters), or an explicitly approved weaker spec. No module cache patch or unreviewed fork was introduced. The 32+1 bound is packets, not a wall-clock guarantee. The tables retain late tails rather than filtering them out. Auto 500/250 thresholds and W=4096 remain provisional; no crossover or full priority-contention calibration is claimed.
