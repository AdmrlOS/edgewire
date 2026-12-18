# Transport evaluation summary

This is a summary of the local transport measurements behind the design. The
normative behaviour is in [spec/](../spec/); [fast failover](fast-failover.md)
and [native link recovery](native-link-recovery.md) cover path recovery in
detail. All numbers are from host-local or virtual-network runs on a single
machine, mostly single trials or small repetitions. They are informative, not
service-level figures, and do not establish WAN capacity or production
availability.

## Congestion control and loss

At 40 ms RTT, 10% random loss, 256-byte messages, 2000 messages/s and a 500 ms
Deadline, a two-second trial delivered 1296/4000 messages with Cubic, 3980/4000
with BBR, and 4000/4000 with BBR plus expiry of queued datagrams. The SDK
therefore defaults to a BBR-style sender-local controller (with Cubic
selectable) and drops expired Deadline datagrams from the send queue instead of
transmitting them late.

At 18% random loss and 150 ms or 600 ms RTT, loss-based congestion control
cannot sustain the offered Lossy load even with forward error correction; the
coding itself recovers losses within its budgets, but end-to-end delivery is
limited by congestion response. Lossy budgets are therefore best-effort at high
loss and the SDK reports when a budget cannot be met.

## Bulk throughput

Host-local bulk runs against bare QUIC over UDP on the same QUIC fork and
congestion controller (three connections per mode, delivered bytes including
startup):

| Path | EdgeWire vs raw QUIC |
|---|---|
| Mac loopback | about 95-97% |
| Linux, IP MTU 1280/1500/9000 | about 86-88% |
| Virtual network, RTT 100 ms, 20 s | favourable in one batch; noisy, not a capacity claim |

## Path MTU, receive batching and rate caps

DPLPMTUD is enabled. On Linux the direct path uses receive batching and UDP GRO,
and GSO/ECN are preserved through the QUIC library; macOS falls back to one send
per datagram. Signed and local rate caps are enforced on the direct path without
disabling those capabilities. Receive windows start small and grow with
consumption and RTT up to fixed ceilings (256 MiB per stream, 512 MiB per
connection).

## Failover

Virtual-network runs with real ICE and QUIC stacks, five runs per cell, all
recovered. Interruption medians, 0 ms and 40 ms RTT:

| Event | 0 ms | 40 ms RTT |
|---|---:|---:|
| Client address change | about 0.33 s | about 0.41 s |
| Device address change | about 0.32 s | about 0.35 s |
| Silent path loss | about 1.8 s | about 2.25 s |

## Known limits

- Strict "never transmit after the deadline" cannot be guaranteed for data
  already inside the QUIC library's send queue; the SDK bounds that residue and
  counts expiry accordingly.
- Deadline traffic sharing a capped link with Reliable bulk receives a lower
  share than its weight implies; cross-domain scheduling is not fully fair.
- Cross-connection coexistence with other TCP/QUIC flows, link-rate steps and
  long multi-seed runs have not been measured.
- Real NAT rebinding, TURN over TLS recovery and live WAN paths have not been
  measured; the virtual network stands in for them.
