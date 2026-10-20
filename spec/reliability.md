# Reliability classes and their wire encoding

Normative. Requires `wire.md`. Every D1 device MUST implement every class and both
Deadline transports; there is no capability negotiation for them.

## 1. Model

An application declares a **reliability constraint** for each connection. It does
not choose TCP or UDP; the service it addresses has a protocol (`tcp` or `udp`,
section 9.3 of `wire.md`) and the library maps the constraint onto the
transport. Three classes:

| Class | Constraint declared | Meaning |
|---|---|---|
| **Reliable** | none | every byte or message is delivered, in order, exactly once, or the connection fails |
| **Deadline(D)** | `D`: 10 ms..60 s; optional `DeadlineTransport` auto (default) / stream / datagram | each message is delivered whole within about `D` of being submitted, else dropped whole; no ordering guarantee; at most once |
| **Lossy(L, T)** | `L`: acceptable residual loss ratio in (0,1]; `T`: acceptable added latency 1 ms..1 s; optional `O` overhead cap (default 1.0) | messages are sent as datagrams; the library adds forward error correction when needed so that residual loss stays within `L` and recovery delay within `T`, within overhead `O`; no retransmission |

`Lossy(L=1)` means "loss does not matter" and MUST add no overhead.

## 2. Compatibility with service protocols

| Class | `tcp` service | `udp` service |
|---|---|---|
| Reliable | VALID: byte stream (section 3) | VALID: message stream (section 4); boundaries preserved |
| Deadline | INVALID | VALID: stream-per-message or datagram transport (section 5) |
| Lossy | INVALID | VALID: datagrams with adaptive FEC (section 6) |

An invalid combination, and any class parameter outside its range, MUST be refused
with `RELIABILITY_UNSUPPORTED` (13): by the device (authoritative) and by a client
that already knows the service protocol (issuer response `services`,
`control-plane.md` section 4.1) before it opens anything. A device that does not
echo `rel` in `flow_result` is refused by the client with the same error.

Rationale (informative): a tcp service expects an ordered lossless byte stream;
dropping or reordering would corrupt it. A udp service tolerates loss and
reordering by design, so every class is meaningful there.

## 3. Reliable, tcp service: byte stream

`stream_open{target, mode: 0|absent}`; after `stream_result{ok}` the QUIC stream
carries raw bytes in each direction. FIN in one direction maps to
half-close (`shutdown(SHUT_WR)`) on the device socket; a device socket close
maps to FIN toward the client; reset maps to abort (`RST`).

## 4. Reliable, udp service: message stream

`stream_open{target, mode: 1}`; after `stream_result{ok}` each direction carries
frames `varint length || payload` (`wire.md` section 7.2). The device MUST
open one connected UDP socket per stream and map each frame to exactly one
datagram sent and each datagram received to exactly one frame. Properties:
ordered, lossless, exactly once. A stalled stream may delay later messages
(head-of-line blocking is accepted). Maximum message 65507 bytes. Receive
buffer overflow on the UDP side (device cannot send fast enough) MUST apply back
pressure to the client (stop reading the QUIC stream), never drop.

The device MUST send `stream_result` once the service socket is ready, not on
first I/O. A message stream otherwise lives until FIN or reset. When the client
half-closes its direction, the device SHOULD allow in-flight replies a short
grace (reference 1 s), then FIN its direction and close the socket (`wire.md`
section 7.1).

## 5. Deadline, udp service

### 5.1 Establishment

```
flow_open{flow_id, target, rel: "deadline", dl_ms: D, dl_tr: "auto"|"stream"|"datagram", dl_win: W?, prio?}
flow_result{flow_id, ok, rel: "deadline", dl_tr, dl_win}
```

sent on the control stream. `dl_tr` absent means `auto`. D applies to both
directions, and so does `dl_tr`. `dl_win` is the size `W` of the declaring side's receive window (section 5.4.3), 256..65536,
default 4096: `flow_open.dl_win` is the window of the client's receiver (device to
client traffic), `flow_result.dl_win` that of the device's receiver (client to device
traffic). Each side sends only within the window the other declared. One UDP socket
per flow on the device. A `flow_open` with `rel: "deadline"` that also carries
`loss_ppm`, `lat_ms`, `ovh_ppm` or `fec` is refused with `RELIABILITY_UNSUPPORTED`
(section 5.6).

### 5.2 Choosing the transport

Both transports have identical semantics from the application's point of view
(section 5.5). A flow with `dl_tr = stream` uses only section 5.3; `datagram` uses
only section 5.4 and refuses messages above the datagram limit with
`MESSAGE_TOO_LARGE`; `auto` lets each sender choose per message, as follows, and
the receiver MUST accept both transports on every `auto` flow.

An `auto` sender MUST use the stream transport for a message larger than
`DG_MAX` (section 5.4.1) and SHOULD choose, for messages that fit:

- the datagram transport while the flow's submission rate over the last 1 s is at
  least 500 messages/s, until that rate has been below 250 messages/s for 2 s;
- the stream transport otherwise, and at flow start.

Rationale (informative): a stream per message consumes one unit of the peer's
stream credit (`max_streams`, 256 by default) for roughly a round trip plus ack
time; at hundreds of messages per second with a long round trip the credit becomes
the bottleneck, and stream state is the main cost. The thresholds are defaults
that were not measured for the datagram transport (open question). The two
transports MUST NOT be mixed for one message: a message is sent on one transport
only, and a datagram message that cannot be retransmitted (section 5.4.4) is
abandoned, never re-sent as a stream.

The application's `max_message_size` for a Deadline connection is 65507 in `auto`
and `stream`, and `DG_MAX` in `datagram` (re-checked per write, since the path can
change it).

### 5.3 Stream transport (stream per message)

Let `t0` be the time the application submitted the message.

1. If the message exceeds 65507 bytes: fail with `MESSAGE_TOO_LARGE`; send nothing.
2. Open a unidirectional stream (`wire.md` section 7.4: `kind 1`, `flow_id`),
   write the payload, finish the stream (FIN).
3. If a stream cannot be opened (peer stream credit exhausted) or written
   (flow control) before `t0 + D`, drop the message and count it as expired.
4. If at `t0 + D` the peer has not acknowledged all stream data, the sender
   MUST abandon the message with RESET_STREAM code `0x100 DEADLINE_EXPIRED`.
   Retransmission by QUIC loss recovery up to that point is the delivery
   mechanism; the sender MUST NOT keep retransmitting after the reset.
5. Streams are scheduled by the flow's priority (`wire.md` section 7.3). An
   implementation SHOULD send older messages first.

A receiver delivers a message when its stream's FIN is reached and all bytes are
available. It MUST NOT deliver partial messages, MUST discard messages whose stream
was reset and MUST bound memory by limiting concurrent open messages to the
advertised stream credit.

### 5.4 Datagram transport

#### 5.4.1 Formats

Flow datagrams carry `varint flow_id` first (`wire.md` section 8). Deadline
datagrams then carry a one-byte `kind`:

```
DL_DATA (kind 2): varint flow_id || 02 || msg_id(u32 BE) || low(u32 BE) || body
DL_ACK  (kind 3): varint flow_id || 03 || cum(u32 BE) || count(u8) || count x range
range           : varint start_off || varint len       ; start_off >= 1, len >= 1
```

`body` is the whole application message (0 or more bytes). The message size limit

```
DG_MAX = max DATAGRAM frame payload negotiated on the path
         - length of varint(flow_id) - 9
```

so no fragmentation exists in this transport; the limit follows the path and may
shrink after a path change. `msg_id` is a per-flow, per-direction counter starting
at 0 and incrementing by 1 per message, modulo 2^32 (comparisons modulo 2^32).
`low` is the sender's lowest unresolved `msg_id`, where a message is *resolved*
when it was acknowledged or abandoned (section 5.4.4). Every transmission and
retransmission of a message has the same `msg_id` and body; `low` is current at the
time of each transmission.

`cum` is the receiver's lowest `msg_id` that is neither received nor below the
sender's `low`; every id below `cum` is received or resolved. The `count` ranges
(0..16, ascending, non-overlapping) each cover ids `cum + start_off` through
`cum + start_off + len - 1` that were received; `cum` itself is never inside a
range (`start_off >= 1`). The largest ack is 94 bytes, including an
8-byte flow id (W=65536 and sixteen large-offset singleton ranges).

#### 5.4.2 Sender

1. If the message exceeds `DG_MAX` and the flow's `dl_tr` is `datagram`: fail with
   `MESSAGE_TOO_LARGE`, send nothing. (For `auto`, section 5.2.)
2. If `msg_id - low >= W` (the window declared by the peer), no id is available:
   wait until the oldest messages resolve; if that is not possible before
   `t0 + D`, drop and count the message as expired.
3. Assign `msg_id`, send `DL_DATA` through the QUIC DATAGRAM send path and keep
   the message until it is acknowledged or abandoned.
4. Retransmit the same datagram while unacknowledged (section 5.4.4).
5. At `t0 + D` abandon the message: it is resolved, it is not sent again, and a
   later transmission's `low` reflects it. No packet announces the abandonment.

#### 5.4.3 Receiver

The receiver keeps `base` (the highest `low` seen, initially 0) and a bitmap of
`W` bits over ids `[base, base + W)`.

- On `DL_DATA`: advance `base` to `low` if `low` is ahead (clearing bits below it).
  If `msg_id` is outside `[base, base + W)` (below `base`: a stale retransmission;
  at or above `base + W`: a window violation by the sender) drop it silently. If
  its bit is set, it is a duplicate: do not deliver it. Otherwise set the bit and
  deliver the message to the service at once. There is no reordering delay:
  delivery order is arrival order, as for the stream transport.
- `cum` is the lowest id at or above `base` whose bit is clear; ranges are the
  runs of set bits above `cum`, the most recent 16 if there are more.
- Acknowledgements: the receiver SHOULD send a `DL_ACK` after every second
  `DL_DATA` and within 5 ms of the first unacknowledged one, MUST send one
  promptly (within 5 ms) on any duplicate or gap, and MUST NOT send more than one
  per 1 ms. Memory is bounded by `W` bits per flow and direction.

#### 5.4.4 Retransmission

The sender computes `rto = srtt + max(4 x rttvar, 5 ms) + 5 ms` from the QUIC
connection's RTT estimate and retransmits an unacknowledged message when `rto`
passes without an acknowledgement covering it, then at `1.5 x` the previous
interval, until acknowledged or until `t0 + D`. A message is acknowledged when
`cum` is above its id or a range covers it. The sender SHOULD NOT retransmit when
the remaining time `t0 + D - now` is below `srtt / 2`; if a retransmission no
longer fits `DG_MAX` after a path change, the message is abandoned (counted
expired). Earliest deadline first within a flow; flows are scheduled by priority
(`wire.md` section 7.3) with acknowledgements at critical priority.

If `D` is below one round trip, retransmission cannot help; applications should
use Lossy. An implementation MAY warn in diagnostics.

#### 5.4.5 Congestion and flow control

`DL_DATA` and `DL_ACK` MUST be sent through the QUIC DATAGRAM send path so that
the connection's congestion controller and pacing apply to them (RFC 9221
section 5.4); retransmissions are new datagrams in the same budget. A sender MUST
NOT bypass the controller with raw sends. A datagram that cannot get congestion
budget is queued; the queue holds at most 1 s of the connection's current send
rate, and messages that wait past their `t0 + D` are dropped unsent (counted
expired). Acknowledgements are exempt from the 25 ms drop of `wire.md` section 7.3
and dropped only when the queue is full. There is no per-flow credit beyond the
window `W`.

### 5.5 Semantics common to both transports

Whole-message atomicity, unordered delivery, at most once, loss only through
deadline expiry or session loss. `D` is a sender-side abandon bound: a message can
be delivered somewhat after `D` when the reset (stream) or the last retransmission
(datagram) is in flight. The application sees the same events, counters and errors
for both (expired messages are counted, not reported as write errors). Write
returns when the message is queued, not when it is delivered.

Each valid submission on an open flow MUST reach exactly one sender terminal
state: acknowledged, expired_unsent, unconfirmed, or lost-unknown at flow/session
close. expired_unsent means abandoned without transport handoff (datagrams:
without packetization); unconfirmed means handed to the transport but not fully
acknowledged before abandonment at D. Stream implementations without a per-message
packetization hook MUST conservatively classify attempted writes as handoff;
unconfirmed therefore does NOT assert that bytes reached the wire or receiver.
Retries and late ACKs MUST NOT add a second terminal outcome. A receiver's
delivered counter MUST count each message at most once, independently of sender
acknowledgment. At flow close, submitted MUST equal acknowledged + expired_unsent
+ unconfirmed + lost-unknown.
Rejected oversize or already-closed writes are not submissions. An admitted write
racing close is a submission even if its caller observes a close error.
DeadlineExpired is a sender abandonment diagnostic, NOT receiver loss: delivery
can precede D while its ACK arrives later. A separate
DeadlineResets diagnostic MAY count unconditional reset attempts, but MUST NOT
be presented as exact expirations. Partial successful payload writes MUST meter
accepted application bytes once; retransmissions and framing MUST NOT be billed.
The sender-local expiry and overload rules in transport.md sections 2-3 apply.
ACK timing bounds generation/admission attempts, not delivery under congestion.
Failed ACK admission MUST retain pending state and retry/coalesce; successful
admissions MUST remain at least 1 ms apart, at critical priority without age drop.

### 5.6 FEC

Forward error correction is NOT used with Deadline flows in this version:
retransmission before `D` is the recovery mechanism, parity would add latency
(grouping) and bandwidth, and the case where `D` is below a round trip belongs to
Lossy. A `flow_open` combining `rel: "deadline"` with FEC or lossy budget fields is
refused (section 5.1). The stream and datagram formats leave no room for parity
shards; a later revision would add a new `dl_tr` value.

## 6. Lossy, udp service

### 6.1 Establishment and formats

This section defines the fec2 format family. `fec.coder` MUST be `cauchy`
unless both endpoints support and select another specified coder; unsupported
coders MUST fail with `RELIABILITY_UNSUPPORTED`. Cauchy MUST be supported.
The Cauchy format and requirements below supersede older seven-byte XOR framing.

```
varint flow_id || kind:u8 || group:u32be || index:u8 || k:u8 || m:u8 || body
kind=0 source, index<k; kind=1 repair, index<m
2<=k<=64, 1<=m<=64; k=0 means unprotected source, index=0 (m ignored)
```

Source bodies are original application bytes. Coded symbols are
`length:u16be || application bytes`, zero-padded to the maximum symbol length.
Arithmetic MUST use GF(256), polynomial 0x11d. Systematic rows are the identity;
repair row r, column j MUST be `inverse(r XOR (64+j))`, r=0..m-1, j=0..k-1.
Any k of k+m symbols suffice. Dimensions MUST remain immutable within a group.
Invalid dimensions, indexes and inconsistent metadata MUST be discarded before
allocation. The maximum application message MUST reserve eight header bytes
and two repair length bytes in addition to the flow-id varint. Group numbers
MUST compare modulo 2^32; receivers MUST preserve the 32-group bound and the
gap-evidence expiry in section 6.2. Parity and framing MUST NOT be billed.

A paused sender MAY emit a partial-close repair with `kind=2` and one additional
`actual:u8` byte immediately after m (`1<=actual<k`). The first actual source
positions exist; positions actual..k-1 are virtual all-zero symbols, not empty
application messages. Dimensions k,m and the Cauchy coefficients remain unchanged.
Every repair for a partial group MUST repeat actual; receivers MUST reject
inconsistent counts, reconstruct only actual sources and skip virtual positions
without delivery or loss accounting. Source packets retain kind=0. Receivers MUST
support kind=2. The sender SHOULD flush after at most min(20 ms,T/4) of inactivity,
subject to the same overhead admission cap; infeasible protection is budget_unmet.
Partial repairs require nine header bytes plus two symbol-length bytes; senders
MUST reserve this additional byte in their maximum application message size.

`flow_open{flow_id, target, rel:"lossy", loss_ppm:L*1e6, lat_ms:T,
ovh_ppm:O*1e6, fec:{coder}}` is answered with `flow_result{rel:"lossy",fec:{coder}}`.
The device MUST echo the selected coder and reliability; a missing or unsupported
echo MUST close the flow with `RELIABILITY_UNSUPPORTED`. Budgets apply to both
directions, with independent sender control. Kinds 2 and 3 belong only to Deadline.
Clients MUST report the application maximum and reject larger messages with
`MESSAGE_TOO_LARGE`.

### 6.2 Receiver behaviour

- Deliver in (group, index) order. Rebuild a missing datagram as soon as the
  group's parity and the other `k-1` datagrams are in.
- Give up on a gap after `T` (`lat_ms`) from the arrival of the first datagram
  that revealed it, or when a datagram arrives more than 32 groups ahead. Late
  datagrams are dropped.
- Send `flow_stats` (`wire.md` section 6.6) with window counters:
  `rx` data datagrams received, `lost_raw` missing before repair, `lost_final`
  missing after repair and expiry. A wholly missing group of unknown size counts
  as one.

### 6.3 Sender control (requirements)

The sender MUST send source messages immediately and choose k,m jointly from
recent flow_stats, subject to the latency and byte-admission caps. At each repair
admission, total repair shard bytes admitted in the trailing second, including
two-byte length prefixes, MUST NOT exceed O times application source bytes
admitted in that second. Unused credit MUST expire after one second. This is an
admission rule, not a ratio over every subsequent empty transmission window.

The chosen group fill delay plus interleaving and jitter MUST fit T. A sender
MUST close or flush incomplete groups on an application pause before their
recovery delay exceeds T; it MUST NOT claim a steady-state guarantee for startup
or pauses it does not protect. Group dimensions MUST NOT change after emission.
Interleaving MAY spread shards across groups or time without a new header field;
(group,index) remains the identity, and receivers MUST NOT infer arrival order.
The reference sender separates repairs by estimated mean burst length times the
source interval, clamped to the remaining T budget divided by repair count; it
admits delayed repairs at emission, never reuses expired overhead credit, and
leaves original source transmission unblocked.

#### Optional sliding-window RLC

Endpoints MAY request and echo `fec:{coder:"rlc"}`; unsupported selections MUST
fail rather than silently substitute Cauchy. Cauchy remains the default.

```
source: varint flow_id || 0:u8 || source_id:u32be || application bytes
repair: varint flow_id || 1:u8 || window_start:u32be || window_len:u8
        || repair_key:u16be || symbol_size:u16be || coded bytes
```

W is 1..64 contiguous source symbols (`length:u16be || bytes`, zero padded).
Coefficients MUST follow RFC 8681 section 3.6 GF256 DT=15 using RFC 8682 TinyMT32
initialized with repair_key and nonzero low-byte rejection sampling. Symbol size
MUST equal coded body size; arithmetic uses polynomial 0x11d. IDs wrap modulo
2^32. This is EdgeWire framing, not FECFRAME framing. Receivers MUST bound known
sources to 64 and retained independent rank to 64, discard equations referencing
expired unknowns, and never infer recovery from deficient rank. Solvable subsets
MUST be deliverable without full-window rank. Gap-evidence expiry T still applies.
The sender adapts its repair ratio from measured loss/burst and the negotiated
budgets; no fixed repair cadence is negotiated. Maximum application payload MUST
reserve ten repair header bytes and two length bytes plus flow-id varint.

Loss estimation SHOULD use recent source-position windows, fast attack and slow
decay, and a burst model. The sender MUST reactivate protection within one
received flow_stats interval of renewed loss. After five seconds of measured
zero raw loss it SHOULD disable parity; L=1 MUST disable parity. When no allowed
parameters meet the target, or measured final residual exceeds L, it MUST use
the strongest allowed protection and emit budget_unmet at most once per ten
seconds while unmet. A predictive model MUST NOT replace measured feasibility.

Informative: independent-loss selection can use binomial tails; correlated loss
can use a stationary two-state Gilbert-Elliott model inferred from raw probability
and mean run length. Interleaving depth should fit estimated run length within T.

### 6.4 The overhead cap O

The default O MUST be 1.0; applications MAY lower it. Parity MUST NOT be billed,
but consumes bandwidth and congestion window. Informative: O=0.5 cannot meet all
short-window burst budgets at 18% loss. Even O=1 does not guarantee L=0.001 and
T=300 ms at 100 messages/s with mean burst 3; infeasibility must be surfaced.

## 7. Priority

All classes use `prio` of `flow_open` / `stream_open` and the sender-side
scheduler of `wire.md` section 7.3.

## 8. Device requirements

A D1 device MUST: apply the compatibility matrix of section 2; implement mode 1
streams, both Deadline transports (unidirectional streams and datagrams with
acknowledgement, duplicate suppression and window), lossy flows with fec2 and the
`cauchy` coder, `flow_stats` in both roles and the sender control rules; bind one UDP
socket per mode-1 stream and per flow; close the socket when the stream or flow
ends; MAY close an idle UDP-backed stream or flow after at least 300 s without
traffic in either direction (`SERVICE_CLOSED`).

## 9. Session loss (informative here, normative in `client-api.md` section 7)

Reliable connections cannot survive loss of the session because in-flight bytes
are lost. Deadline and lossy connections carry independent messages and MAY be
re-bound to a replacement session by the client library.

## 10. Metering of the classes

Usage is application payload bytes only (`wire.md` section 11): for Deadline, the
message body once at its first transmission (stream or datagram), never its
retransmissions, acknowledgements or stream and datagram headers; for Lossy, the
message body of data datagrams, never parity; for Reliable, stream payload (message
frames without the length prefix).

## 11. Test vectors

Hand-derived (to be confirmed by the reference implementation, `vectors/CASES.md`):

```
stream_open mode 1, target "http":
  00000013 a2 64 6d6f6465 01 66 746172676574 64 68747470
message frame of "abcd":                    04 61626364
deadline uni stream, flow 37, payload "ab": 01 25 6162
fec2 data datagram, flow 37, group 7, index 0, k 2, body "ab":
                                            25 00 00000007 00 02 02 6162
fec2 unprotected datagram, flow 37, group 8, body "cd":
                                            25 00 00000008 00 00 02 6364
deadline datagram DL_DATA, flow 37, msg_id 5, low 3, body "ab":
                                            25 02 00000005 00000003 6162
DL_ACK, flow 37, cum 5, one range (start_off 2, len 3) = ids 7,8,9 received:
                                            25 03 00000005 01 02 03
DL_ACK, flow 37, cum 10, no ranges:         25 03 0000000a 00
kick datagram (flow id 0):                  00
```

Full CBOR vectors for `flow_open` with `rel` (including `dl_tr`, `dl_win`),
`flow_result`, `flow_stats`, `notice budget_unmet` are generated by the reference
implementation into `vectors/reliability.json`.
