# Endpoint-local transport behaviour

Normative for C1, C2 and D1; no additional wire fields are introduced here.

## 1. Congestion control

Congestion control is sender-local (RFC 9002 section 7). Each sender MUST obey
QUIC congestion control and pacing, including for parity and retransmissions.
A sender SHOULD use a controller that distinguishes random erasure from
congestion, such as BBR or an equivalent bandwidth/delay-aware controller.
Loss-based controllers alone cannot meet the reliability classes' offered-load
requirements on the measured lossy links. This recommendation is not permission
to ignore congestion, configured rate limits or competing traffic.

Informative evidence: at 40 ms RTT, 10% random loss, 256-byte messages,
2000 messages/s and Deadline 500 ms, the two-second experiment delivered
1296/4000 messages with Cubic, 3980/4000 with BBR, and 4000/4000 with BBR plus
queued-datagram expiry. Cubic and BBR-plus-expiry event-sampled median congestion
windows were 7728 and 55629 bytes. These are single trials, not SLA estimates.
At 18% loss and 150 ms RTT, the current loss-based transport delivered only
821/4000 Lossy messages at nominal 2000/s, taking 67.534 s; at 600 ms RTT,
394/4000 took 261.930 s. Coding-isolation results show that forward error
correction alone does not meet the budgets on these links.

## 2. Expiry

A sender MUST NOT transmit a Deadline message, on either transport, at or after
its original submission deadline. This includes first transmissions,
retransmissions and data already queued inside its QUIC stack. The implementation
MUST be able to expire queued datagrams; checking only before enqueue is
insufficient. Stream data MUST cease being eligible for transmission at expiry,
including after FIN. A reset/control acknowledgement is not message payload.

This is a sender-local transmission requirement, not a receiver wall-clock
lifetime: already transmitted packets can arrive after the deadline. An
implementation MUST NOT claim that local expiry retracts network propagation.
There is no allowance for an uncancellable 32+1-frame transport backlog.

## 3. Admission and overload

A sender SHOULD admit Deadline traffic against its estimated available bandwidth,
not only priority weights. Admission SHOULD reserve room for framing, recovery,
parity and competing Reliable traffic, and SHOULD bound queued bytes by what can
be transmitted within the remaining lifetime. An unavailable estimate MUST NOT
be treated as unlimited measured capacity. Priority is a sharing policy, not a
capacity estimate.

Submission time MUST be captured before waiting for queue, stream or peer-window
capacity. A full bounded application queue MUST wait at most until the original
deadline, without extending it. If capacity is unavailable at expiry, the message
MUST be discarded, counted once as expired, and the write MUST return success.
Closing a session or flow MUST interrupt the wait with the normal closed error;
size and option validation errors MUST remain immediate errors.

Informative: with a 5 Mbit/s FIFO and a competing Reliable stream, BBR plus expiry
at 40 ms RTT and Deadline 50 ms delivered 1030/4000 datagrams, 943 observed after
D; maximum FIFO residence was 91.101 ms. Queue expiry alone does not solve shared
bottleneck admission or retract packetized data. No controller default change is
implied by this evidence.

## 4. Behavioural conformance tests

A conforming implementation MUST support equivalent externally driven tests;
the harness need not use the reference implementation or language.

- **Expiry after stall:** submit 256-byte Deadline messages at 2000/s with
  D=50 ms on each transport; stop sender transmission for at least 1 s after
  filling both application and transport queues, then resume. Instrument sender
  payload emission by message identity and submission time. Stale payload
  transmissions after expiry MUST be zero; in a zero-propagation harness where
  no old packet remains in the network, late deliveries after resumption MUST
  be zero. Include blocked admission, queued retransmission and FIN-complete but
  unacknowledged streams. Ordinary delayed in-flight arrivals are not violations.
- **Random-loss offered load:** exercise 0/1/5/10/18% independent loss and 18%
  Gilbert-Elliott loss with mean run 3, RTT 40/150/300/600 ms, uniform +/-5 ms
  jitter, 100/2000 messages/s, 64/256-byte messages, and capacity at least ten
  times offered source-plus-parity load. Report submission duration, delivered
  goodput versus offered load, final residual and ordered-delivery added latency
  (baseline one-way delay excluded), not only coder-arrival latency. Exercise
  L=0.01,T=150 ms and L=0.001,T=300 ms with O=1; no feasible budget MUST be
  silently reported as met. Use at least 2000 sources per cell and publish seeds;
  zero failures in that sample MUST NOT be described as a 0.1% SLA proof.
- **Budget compliance:** at every repair admission verify repair shard bytes,
  including length prefixes, against source application bytes admitted in the
  preceding second. Check O=0/0.5/1, variable message sizes, startup, pauses,
  resumed traffic and credit expiration. Measure gap expiry from the first later
  evidence; test partial groups and interleaving within T. Test a loss step from
  0 to 18% and require reaction by the next received flow_stats interval.
- **Overload:** repeat Deadline 50/150/500 ms on a 5 Mbit/s, 200 ms bounded FIFO,
  with and without an unbounded Reliable sender on the same connection. Verify
  bounded queues, exact-once expiry counts, progress for both classes and no
  post-deadline payload emission. Report receiver lateness separately from sender
  expiry; priority-only or controller-only success MUST NOT be assumed.
- **Liveness:** independently test idle and bidirectional live traffic at 18%
  loss, 600 ms RTT for each signed liveness profile, and a real blackhole.
  Verify that neither endpoint silently extends the signed timeout. Publish run
  duration and restart count; a short zero-restart run is not a false-alarm bound.

## 5. Receive flow control

Receive flow control is receiver-local, independent of the sender's congestion
controller. Receivers SHOULD start with a small window and grow toward measured
receive consumption bandwidth times RTT with headroom for window updates. A
receiver MUST bound aggregate outstanding stream data per connection, including
when many streams are active. Signed `stream_win_max` and `conn_win_max` are
ceilings, not targets or guaranteed memory allocations; local policy MAY impose
smaller ceilings and MUST NOT exceed the signed ones.

The reference implementation uses quic-go's consumption/RTT autotuner: after
more than half a window is consumed, consuming it in less than four times the
consumed fraction times smoothed RTT doubles the window, up to its ceiling.
This is receive-side BDP feedback; the outbound BBR estimate MUST NOT be used
as a substitute for the inbound bandwidth on asymmetric paths. All preset
bundles share 256 MiB stream and 512 MiB connection ceilings, retaining small
initial windows. The connection credit bounds aggregate buffered stream data;
QUIC metadata, datagrams and application queues have separate bounds.
