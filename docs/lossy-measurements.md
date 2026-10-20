# Lossy measurements

## Multi-parity follow-up

The current candidate uses Cauchy, not XOR. See [FEC evaluation](fec-evaluation.md)
and [all 576 isolated-code measurements](fec-evaluation.csv) for 18% random/bursty
loss, 40/150/300/600 ms RTT, 100/2000 msg/s and 256/1100-byte messages. Selected
real-QUIC measurements show the unlimited-capacity link still cannot sustain
2000 msg/s at 18% loss: 4000 submissions took 57-68 seconds at 150 ms RTT, with
about 79% residual loss. Coding-only performance is not an end-to-end guarantee.

The executable `TestLossyMeasurements` now runs the new profiles and budgets;
it no longer reproduces the old matrix below. Raw new logs are under
`~/.hermes/cache/scratch/edgewire-fec/`.

## Historical single-XOR phase 2b baseline

**Experimental; budgets are not universally met.** Real QUIC over pion vnet,
40 ms path RTT (20 ms each way), no physical bandwidth cap. Fixed random seed
42; one-way QUIC packet drops at 1/5/10%, plus a burst profile dropping five
consecutive packets per hundred writes. Both 100/2000 offered messages/s and
256/1100-byte messages, two budget tuples (L=0.001,T=40ms,O=0.5 and
L=0.01,T=100ms,O=0.25). Each cell submits two seconds of offered traffic,
then waits T+300ms. Send can block under congestion, so elapsed time is also
reported; the high-rate cells are not two-second sustained throughput claims.

Run: `EW_MEASURE_LOSSY=1 go test ./internal/session -run '^TestLossyMeasurements$' -count=1 -v`.
Raw output and actual exit status: `~/.hermes/cache/scratch/edgewire-lossy-measure-final.{log,exit}`.
Source: 38b3c09 (later duration validation and first-loss reactivation do not
change these short-run valid tuples: parity cannot switch off within two seconds).
One run per cell; 200/4000 messages are diagnostic, not statistical proof of
0.1% residual conformance. Overhead below is total parity shard bytes / submitted
data payload bytes, including parity's two length bytes, excluding headers.
This is NOT proof of the arbitrary sliding-one-second cap; see proposals.
Added latency subtracts the 20ms one-way path baseline, retaining QUIC queues,
reorder delay and scheduler effects. No tails are filtered out.

| Offered/s | Bytes | Drop | L / Tms / O | Delivered / submitted | Residual | Overhead | Added p50 / p99 ms | Elapsed s | QUIC lost packets |
|---:|---:|---|---|---|---:|---:|---:|---:|---:|
| 100 | 256 | 1% | 0.001 / 40 / 0.5 | 200/200 | 0.0000 | 0.2217 | 0.154 / 1.035 | 2.332 | 2 |
| 100 | 256 | 1% | 0.01 / 100 / 0.25 | 199/200 | 0.0050 | 0.0907 | 0.160 / 81.039 | 2.392 | 1 |
| 100 | 256 | 5% | 0.001 / 40 / 0.5 | 193/200 | 0.0350 | 0.3175 | 0.098 / 40.173 | 2.330 | 18 |
| 100 | 256 | 5% | 0.01 / 100 / 0.25 | 189/200 | 0.0550 | 0.1713 | 0.143 / 100.141 | 2.390 | 18 |
| 100 | 256 | 10% | 0.001 / 40 / 0.5 | 191/200 | 0.0450 | 0.3175 | 0.092 / 40.152 | 2.330 | 31 |
| 100 | 256 | 10% | 0.01 / 100 / 0.25 | 179/200 | 0.1050 | 0.1814 | 20.358 / 100.623 | 2.390 | 29 |
| 100 | 256 | burst | 0.001 / 40 / 0.5 | 190/200 | 0.0500 | 0.3225 | 0.047 / 40.073 | 2.330 | 13 |
| 100 | 256 | burst | 0.01 / 100 / 0.25 | 188/200 | 0.0600 | 0.1814 | 0.066 / 90.794 | 2.390 | 13 |
| 100 | 1100 | 1% | 0.001 / 40 / 0.5 | 200/200 | 0.0000 | 0.2054 | 0.054 / 10.288 | 2.330 | 2 |
| 100 | 1100 | 1% | 0.01 / 100 / 0.25 | 200/200 | 0.0000 | 0.0902 | 0.054 / 0.930 | 2.390 | 1 |
| 100 | 1100 | 5% | 0.001 / 40 / 0.5 | 191/200 | 0.0450 | 0.3206 | 0.109 / 40.157 | 2.331 | 19 |
| 100 | 1100 | 5% | 0.01 / 100 / 0.25 | 189/200 | 0.0550 | 0.1703 | 0.238 / 100.536 | 2.391 | 18 |
| 100 | 1100 | 10% | 0.001 / 40 / 0.5 | 191/200 | 0.0450 | 0.3206 | 14.823 / 113.254 | 2.331 | 32 |
| 100 | 1100 | 10% | 0.01 / 100 / 0.25 | 184/200 | 0.0800 | 0.1803 | 32.952 / 143.039 | 2.392 | 30 |
| 100 | 1100 | burst | 0.001 / 40 / 0.5 | 190/200 | 0.0500 | 0.3206 | 0.199 / 31.041 | 2.331 | 13 |
| 100 | 1100 | burst | 0.01 / 100 / 0.25 | 188/200 | 0.0600 | 0.1803 | 0.218 / 90.734 | 2.392 | 13 |
| 2000 | 256 | 1% | 0.001 / 40 / 0.5 | 3996/4000 | 0.0010 | 0.2346 | 20.199 / 46.380 | 3.573 | 43 |
| 2000 | 256 | 1% | 0.01 / 100 / 0.25 | 3982/4000 | 0.0045 | 0.0129 | 39.028 / 121.182 | 3.083 | 37 |
| 2000 | 256 | 5% | 0.001 / 40 / 0.5 | 3952/4000 | 0.0120 | 0.2910 | 43.019 / 125.750 | 8.265 | 239 |
| 2000 | 256 | 5% | 0.01 / 100 / 0.25 | 3937/4000 | 0.0158 | 0.1728 | 83.161 / 185.632 | 7.763 | 220 |
| 2000 | 256 | 10% | 0.001 / 40 / 0.5 | 3861/4000 | 0.0348 | 0.3041 | 83.602 / 166.893 | 12.395 | 492 |
| 2000 | 256 | 10% | 0.01 / 100 / 0.25 | 3832/4000 | 0.0420 | 0.1741 | 102.413 / 224.401 | 11.142 | 436 |
| 2000 | 256 | burst | 0.001 / 40 / 0.5 | 3810/4000 | 0.0475 | 0.2988 | 40.425 / 81.576 | 5.043 | 260 |
| 2000 | 256 | burst | 0.01 / 100 / 0.25 | 3803/4000 | 0.0493 | 0.1756 | 99.239 / 141.513 | 4.614 | 236 |
| 2000 | 1100 | 1% | 0.001 / 40 / 0.5 | 3997/4000 | 0.0008 | 0.2452 | 59.666 / 123.296 | 9.287 | 43 |
| 2000 | 1100 | 1% | 0.01 / 100 / 0.25 | 3986/4000 | 0.0035 | 0.0338 | 73.631 / 164.030 | 7.844 | 37 |
| 2000 | 1100 | 5% | 0.001 / 40 / 0.5 | 2522/4000 | 0.3695 | 0.3173 | 156.495 / 252.920 | 25.074 | 249 |
| 2000 | 1100 | 5% | 0.01 / 100 / 0.25 | 2757/4000 | 0.3108 | 0.1906 | 166.703 / 295.445 | 23.020 | 224 |
| 2000 | 1100 | 10% | 0.001 / 40 / 0.5 | 1650/4000 | 0.5875 | 0.3223 | 211.586 / 377.862 | 37.989 | 504 |
| 2000 | 1100 | 10% | 0.01 / 100 / 0.25 | 1876/4000 | 0.5310 | 0.1916 | 222.376 / 406.789 | 32.799 | 438 |
| 2000 | 1100 | burst | 0.001 / 40 / 0.5 | 3796/4000 | 0.0510 | 0.3181 | 84.469 / 125.394 | 14.070 | 264 |
| 2000 | 1100 | burst | 0.01 / 100 / 0.25 | 3805/4000 | 0.0488 | 0.1878 | 103.020 / 185.631 | 12.772 | 239 |

## Interpretation

- XOR does repair single losses, but 5/10% loss generally cannot satisfy
  L=0.001 at these overhead caps. Burst loss defeats single-parity repair;
  `budget_unmet` is the required outcome, not a claim that FEC meets any target.
- High-rate 1100-byte runs take far longer than the two seconds of offered
  traffic. This is consistent with the already measured loss-based QUIC
  congestion bottleneck, not insufficient vnet physical capacity. These runs
  record QUIC loss counts, not cwnd: refer to the phase 2a qlog evidence in
  deadline-measurements.md rather than inventing a new measured cwnd here.
- Added p99 sometimes exceeds T, including lower-rate traffic: mean-interval
  group selection does not impose a hard parity-arrival deadline under jitter,
  pauses, or controller queues. This is an implementation/contract acceptance
  gap, not something explained away entirely as congestion.
- The matrix does not prove sliding-window byte overhead or steady-state
  confidence. It includes startup learning and group-boundary adaptation.
  See lossy-spec-proposals.md for the explicit unresolved definitions.
