# Deadline spec clarifications: owner decision

The owner approved strict sender-local expiry, not the proposed 32+1 exception.
`spec/transport.md` sections 2-3 and `spec/reliability.md` section 5.5 are now
normative for expiry, acknowledgement-based counting, overload and ACK pressure.
The proposal below is historical evidence, not permission to transmit stale
queued payload. The reference transport still needs the separately owned fork
integration; exact after-FIN counting remains open.

These changes require owner approval. `spec/reliability.md` remains normative;
this document does not declare the implementation conformant by changing the
contract underneath it.

## Section 5.5: downstream residue

Proposed text:

> The sender MUST check the original submission deadline before admitting each
> first transmission or retransmission to its transport. An implementation using
> a transport without queued-frame cancellation MAY retain at most 32 previously
> admitted DATAGRAM frames and one blocked enqueue per connection beyond that
> check. It MUST NOT create additional transport enqueue workers to evade this
> bound. This is a bound on uncancellable work, not a duration bound: congestion
> control or a path stall can delay those frames arbitrarily. Applications that
> require a receiver wall-clock validity bound need an explicit on-wire lifetime
> contract; the existing DL_DATA format carries none.

The stronger alternative (matching the requested strict transmission bound) is
an expiry-aware quic-go packetization queue: enqueue accepts a cancellation or
expiry predicate and checks it immediately before sending the frame. The current
public `SendDatagram([]byte)` API cannot provide that guarantee. No local module
cache changes or new fork are included in this work. The deterministic
`TestDeadlineCongestionResidueBound` demonstrates the distinction.

The 32+1 count covers queue slots plus one blocked Add, not arbitrary network
packets already in flight. It cannot bound total late arrivals over a path with
unbounded propagation delay, nor a receiver application deliberately not reading.

## Section 5.5: stream expiry diagnostics

Proposed text:

> `DeadlineExpired` counts messages abandoned before complete transport
> acknowledgement, including after successful payload Write and FIN. A separate
> `DeadlineResets` diagnostic MAY count unconditional reset-at-D attempts even
> when acknowledgement completion is unavailable. It MUST NOT be represented as
> an exact expired-message counter: a fully acknowledged stream may also receive
> an unconditional reset call. Successful partial payload writes count their
> accepted application bytes once for tx metering, even if the remainder fails;
> no retransmitted bytes or transport headers count.

The first sentence is the intended exact rule, not yet implemented after FIN.
quic-go `SendStream.Context` ends on `Close`, not complete acknowledgement;
counting every timer firing would falsely mark every successful stream expired.
A completion hook or equivalent transport observation is required. Do not use a
receiver ACK invented outside the existing wire format without a spec revision.

## Sections 5.4.2 / 5.5: application queue overload

Proposed text (implemented):

> Submission time `t0` is captured before queue admission. If the bounded
> application queue is full, Write MUST wait for capacity until `t0+D`, without
> resetting the deadline. If no capacity becomes available, the message is
> discarded, `DeadlineExpired` increments once and Write returns success. A
> session/flow close interrupts the wait with the usual closed error. Size and
> option validation errors remain immediate errors. Write otherwise returns when
> the message is queued, not delivered.

The implementation uses a 4096-message application queue, a peer-window waiting
list, and a per-connection datagram queue capped by trailing-second transmitted
bytes (1200-byte cold-start minimum) and 4096 frames. The aggregate memory and
window-pressure behavior still need the complete deterministic acceptance pass;
a per-message size bound does not imply the desired connection-wide byte bound.

## Sections 5.4.3 / 5.4.5: ACK pressure

Clarification to consider:

> The 5 ms policy bounds ACK generation/admission attempts, not transport
> delivery under congestion. When queue admission is refused, retain pending ACK
> state and retry/coalesce; never lose the only knowledge that an ACK is owed.
> Successful admissions MUST remain at least 1 ms apart. ACK frames use critical
> priority and have no 25 ms age drop.

Implemented policy: second DATA, gap or duplicate prompts an attempt; otherwise
first DATA schedules +5 ms. Attempts observe the 1 ms minimum. Admission failure
retries after 1 ms. Existing queued ACKs are not yet coalesced into a single
latest-state frame, so full downstream ACK-pressure calibration remains open.
