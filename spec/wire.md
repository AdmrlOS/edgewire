# EdgeWire wire format (ALPN `edgewire`)

Normative. Companion to `grant.md`, `reliability.md`, `paths.md`. This document
is self-contained; no earlier protocol version is supported or described.

## 1. Cryptography

| Item | Algorithm |
|---|---|
| Identity / issuer signature | Ed25519 and ML-DSA-65 (FIPS 204); both MUST verify. A client or device identity MAY hold ML-DSA-87 instead of ML-DSA-65 (`grant.md` section 1.3); issuer keys stay ML-DSA-65 |
| ML-DSA signing | deterministic variant, empty context string; domain separation by message prefix |
| Key sizes | Ed25519 pub 32 B, ML-DSA-65 pub 1952 B, ML-DSA-87 pub 2592 B; signatures 64 B, 3309 B and 4627 B |
| TLS | 1.3 inside QUIC, ephemeral self-signed Ed25519 certificate per connection |
| TLS key exchange | client offers only `SecP384r1MLKEM1024` (4589) by default; device accepts it and `X25519MLKEM768` (4588); `SecP256r1MLKEM768` MAY be configured; a classical-only group MUST NOT be configurable |
| Hash | SHA-256 |

Rationale for "offers only": some TLS stacks rank groups themselves and ignore
offer order; offering a single group is the portable way to select it.

## 2. QUIC and TLS profile

### 2.1 ALPN and versions

Customer sessions use exactly one ALPN, `edgewire`, with signed grant schema 3. A client and a
device offer only this ALPN. A peer that offers any other ALPN fails the handshake (TLS alert `no_application_protocol`);
nothing is negotiated down. `admrl-rescue` is the internal rescue
application's own protocol identifier and is versioned independently of this
document.

### 2.2 Connection parameters

- QUIC version 1 (RFC 9000) and 2 (RFC 9369) MAY both be used.
- DATAGRAM frames (RFC 9221) MUST be enabled. `max_datagram_frame_size` SHOULD
  be the maximum the stack supports (>= 1200).
- Unidirectional streams MUST be enabled. The limit
  `initial_max_streams_uni` MUST be `max_streams` of the resolved parameters;
  `initial_max_streams_bidi` MUST be `max_streams + 1` (the control stream).
- The remote address QUIC sees is one fixed virtual address, so the path under QUIC
  can change without QUIC migration. Implementations MUST NOT rely on QUIC
  connection migration or on PATH_CHALLENGE for this (see `paths.md` section 9).
- The QUIC handshake timer is 10 s; this limit applies only to the QUIC
  handshake. How long a device waits for the client is local policy bounded by
  the ICE timeout (`paths.md` section 7). Idle timeout and keep-alive are from the
  resolved preset (section 2.3). Congestion control: unspecified, a standard
  loss-based controller.
- Initial packet size: <= 1200; PMTU discovery SHOULD be enabled.

### 2.3 Presets and bounds

| | default | low-latency | bulk |
|---|---|---|---|
| max_idle_ms | 30000 | 15000 | 60000 |
| keepalive_ms | 10000 | 5000 | 15000 |
| stream_win_init / max | 512K / 256M | 256K / 256M | 1M / 256M |
| conn_win_max | 512M | 512M | 512M |
| max_streams | 256 | 256 | 64 |

After applying `overrides`: idle 10 s..300 s; keepalive 2 s..60 s and below idle;
stream window max <= 256 MiB, init in [16 KiB, max]; connection window max
<= 512 MiB and >= stream window max; `max_streams` in [1, `limits.streams`]. Default
values are clamped to `limits.streams`; an explicit override above it is an error.
If only a window ceiling is overridden, the preset initial window is clamped
to that ceiling. An explicit initial window above its ceiling is an error.
These bundles select initial windows and timers, not link-speed classes.
Receive windows grow locally with measured consumption and RTT, subject to the
signed ceilings; the ceilings are not eagerly allocated buffers. See
[transport.md](transport.md#5-receive-flow-control).

The recovery timers of `paths.md` section 7 MAY shorten failover but MUST NOT
make `max_idle_ms` exceed the bounds above.

### 2.4 TLS identity

Each side presents an ephemeral self-signed Ed25519 certificate. Peers do not
validate the certificate chain; the client sets "skip verification", the
server requires a client certificate. The certificate is not the identity:
each side records SHA-256 of the peer certificate's SubjectPublicKeyInfo (DER)
for Auth (section 6.3).

## 3. Session identifiers

`^ew_[0-9a-f]{20}$` for customer sessions. Safe to splice into NATS subjects.

## 4. Session state machine

```
IDLE -> OPENING (control plane returns grant) -> ICE -> HANDSHAKE -> AUTH -> ESTABLISHED
ESTABLISHED <-> RECOVERING (path lost, QUIC alive, see paths.md)
ESTABLISHED|RECOVERING -> CLOSING -> CLOSED
```

A failure in OPENING, ICE, HANDSHAKE or AUTH moves directly to CLOSED. CLOSING
is entered only from ESTABLISHED or RECOVERING.

- OPENING ends when the client holds a verified grant and the device ICE answer.
  Client deadline 20 s from the session request, ICE wait 15 s (`paths.md` 7).
- HANDSHAKE ends when TLS completes; AUTH when both `auth` messages verify.
  Auth deadline 10 s after handshake completion.
- A device MUST accept no data stream, flow or datagram before both `auth`
  messages verified. A client MUST send none.
- RECOVERING is entered when the path layer reports the selected path lost;
  the QUIC connection stays up. It ends when the path layer reports a usable path
  (back to ESTABLISHED) or the idle timeout fires (CLOSED, `NO_PATH`).
- CLOSING: either side sends CONNECTION_CLOSE with an application error code
  of section 9; the receiver MUST treat the code as authoritative. Device
  accounts the final usage record on CLOSED.
- A session ends at `exp` of the last accepted grant with `GRANT_EXPIRED`.

## 5. Control stream

### 5.1 Framing

The first bidirectional stream the client opens is the control stream. Each
message is a 4-byte big-endian length followed by one CBOR map, maximum 256 KiB.
Open-stream and open-flow messages are limited to 4 KiB. A receiver MUST drop
control messages beyond 100 per second per connection.

## 6. Control messages

### 6.1 Envelope

```
Msg = { "t": tstr, "seq": uint?, "flow_id": uint?,
        "auth": Auth?, "hello": Hello?, "renew": SignedGrant?,
        "flow_open": FlowOpen?, "flow_result": FlowResult?,
        "flow_stats": FlowStats?, "stats": PeerStats?, "notice": Notice? }
t in: auth hello renew flow_open flow_result flow_close flow_stats ping pong stats notice
```

Exactly one body field matching `t` is present. Unknown `t` values MUST be
ignored (but count toward the rate limit).

### 6.2 `hello`

```
Hello = { "lib_version": tstr, "caps": [tstr] }
```

`lib_version` is informative. `caps` is reserved for optional extensions added by
later revisions and is empty in this revision: every feature in this document is
mandatory for the roles that claim the conformance level (`README.md` section 3).
Each side sends `hello` once, right after its `auth` verifies. A feature named in
`caps` MUST NOT be used until the peer's `hello` advertised it.

### 6.3 Auth

```
Auth    = { "role": "client"|"device", "sig_ed25519": bstr, "sig_mldsa65": bstr }   ; version 1, ML-DSA-65 signer
Auth v2 = { "role": "client"|"device", "sig_ed25519": bstr,
            "sig_pq": { "alg": tstr, "kid": tstr, "sig": bstr } }              ; any other signer
signed bytes = "edgewire-auth" || role || sid || SHA256(grant bytes)
             || SHA256(signer's own certificate SPKI) || SHA256(peer's certificate SPKI)
             || ExportKeyingMaterial("edgewire auth", context = sid, length = 64)
```

`role` and `sid` are ASCII, no separators. `SHA256(grant bytes)` is over the
`grant` bstr of the SignedGrant the session was opened with (not a later
re-issue). The verifier uses `client_pub` for role client and `device_pub` for
role device, builds the message with its own and peer SPKI hashes swapped, and
requires both signatures. The client sends `auth` first; the device verifies and
answers. Failure closes with `AUTH_FAILED` (8). Vector: `vectors/auth.json`.

The form follows the signer's key (`grant.md` section 1.3), not the grant
version: an ML-DSA-65 key sends version 1 (also under a v5 grant), any other key
sends version 2 with `sig_pq.alg` its algorithm and `sig_pq.kid` its KID. The
verifier requires exactly the form of the key the grant names: `sig_mldsa65`
for ML-DSA-65; for any other key `sig_pq` with matching `alg` and `kid` and no
`sig_mldsa65`. The signed bytes are the same for both versions. Vectors:
`vectors/identity_v2.json`.

### 6.4 `renew` and `notice`

`renew` (client to device) carries a SignedGrant that is a successor of the last
accepted grant per `grant.md` section 5. The device verifies and answers with a
`notice`:

```
Notice = { "kind": tstr, "reason": tstr?, "rev": uint?, "code": uint?, "flow_id": uint? }
kind in: expiring renewed renew_denied revoked budget_unmet
```

- `renewed{rev}`: successor accepted; `rev` is the accepted revision.
- `renew_denied{code}`: successor rejected; `code` is an error code of section 9
  (`GRANT_INVALID`, `GRANT_EXPIRED`, `TARGET_DENIED` for an unavailable added
  service, `LIMIT_EXCEEDED`). The previous grant stays in force. `reason` is a
  fixed string per code.
- `expiring`: device asks the client to renew; sent at two thirds of the
  remaining life of the current grant and again every 30 s until renewed.
- `revoked`: courtesy before CONNECTION_CLOSE `REVOKED`; the close code is
  authoritative.
- `budget_unmet{flow_id}`: a lossy flow cannot meet its declared budget
  (`reliability.md` section 6.3).

The device processes `renew` messages one at a time in order of arrival and
answers each exactly once.

### 6.5 `ping` / `pong`, `stats`

`ping{seq}` is answered by `pong{seq}` immediately. `stats` carries every 30 s

```
PeerStats = { "app_tx": uint, "app_rx": uint, "wire_tx": uint, "wire_rx": uint, "streams": uint }
```

of the sender: cumulative `app_*` are application payload bytes as metered in
section 11, `wire_*` cumulative QUIC packet bytes sent and received at the path
boundary (diagnostics only, never billed), `streams` the open streams and flows.

### 6.6 `flow_stats`

Optional unsigned counters `observed`, `loss_runs` and `max_burst` extend the
report. `observed` MUST count original source positions advanced in delivery
order during the reporting interval, including repaired and abandoned positions.
`lost_raw` MUST count originally missing positions in that same interval; `rx`
counts unique original arrivals, never recovered sources. Use lost_raw/observed
when present; receivers without this field MAY use rx+lost_raw conservatively.
Unknown wholly missing groups MUST be reported as lower bounds.

Raw-missing positions MUST extend a run; original positions MUST terminate it.
`loss_runs` MUST count new runs, not continuations across report boundaries.
`max_burst` MUST be the largest running length reached in the interval, including
continuing runs. Receivers MUST retain run state across reports.


```
FlowStats = { "flow_id": uint, "window_ms": uint, "rx": uint, "lost_raw": uint, "lost_final": uint }
```

Sent by the receiver of a lossy flow (`reliability.md` section 6) at most every
250 ms and at least every 1 s while the flow carries data. `rx` counts data
datagrams received in the window, `lost_raw` the sequence numbers missing before
repair, `lost_final` those still missing after repair when the reorder window
passed. Sent on the control stream with priority critical.

## 7. Data streams

### 7.1 StreamOpen and StreamResult

Every client-opened bidirectional stream other than the control stream begins
with one framed message (4-byte length + CBOR):

```
StreamOpen   = { "target": tstr, "prio": uint?, "mode": uint? }
StreamResult = { "ok": bool, "code": uint }
```

- `target` MUST be in the last accepted grant's `targets` and a service of the
  device's current binding.
- `prio`: 0 or absent = normal; 1 low, 2 normal, 3 high, 4 critical (see 7.3).
- `mode`: absent or 0 = byte stream; 1 = message stream (`reliability.md`
  section 4). Any other value: `ok=false, code=13`.
- The device MUST send `StreamResult` once the service socket is ready, not on
  first I/O. If `ok` is false it then resets the stream.
  The device MUST reject (`code = 13 RELIABILITY_UNSUPPORTED`) mode 0 toward a
  service whose protocol is `udp` and mode 1 toward a service whose protocol is
  `tcp`. Unknown or not-granted target: `code = 4`. Dial failure: `code = 5`.
- On `ok`, payload flows. Mode 0: raw bytes both ways, FIN per direction, a
  RESET aborts. Mode 1: message frames (7.2). A mode-1 message stream otherwise
  lives until FIN or reset. When the client half-closes it, the device SHOULD
  allow in-flight replies a short grace (reference 1 s), then FIN its direction
  and close the service socket (`reliability.md` section 4).

### 7.2 Message frames

In mode 1, after `StreamResult`, each direction carries a sequence of frames:

```
Frame = varint length || length bytes      ; length <= 65507, 0 allowed
```

A frame is one application message. A receiver seeing `length > 65507` MUST
reset the stream with code `0x101 MESSAGE_TOO_LARGE`. Frames are delivered in
order and without loss. FIN is end of that direction.

### 7.3 Priorities

Weights low 1, normal 4, high 16, critical 64. Competing writers on one
connection (streams, flows, control stream = always critical) share a 64 KiB
round in proportion to weights with a 2 KiB floor per writer per round; a lone
writer is not delayed. The `prio` in `stream_open` / `flow_open` is chosen by the
peer and the receiver clamps it to high (3) for the replies it schedules. A flow
datagram that cannot get budget within 25 ms is dropped (this bound applies to
`lossy` flows; Deadline flows use their own deadline and acknowledgements are
exempt, `reliability.md` section 5.4.5).

### 7.4 Unidirectional message streams

Used only by `deadline` flows. First bytes of a unidirectional stream:

```
varint kind      ; 1 = deadline message
varint flow_id
payload...       ; until FIN
```

A receiver MUST reset (STOP_SENDING with `0x100`) a unidirectional stream with an
unknown `kind`, an unknown `flow_id` or a payload above 65507 bytes
(`0x101`). A sender abandons a message by RESET_STREAM with application error
code `0x100 DEADLINE_EXPIRED`; a receiver MUST discard everything received on a
reset stream and MUST NOT deliver a message whose stream was reset.

## 8. Datagram flows

### 8.1 flow_open / flow_result

`flow_open` is sent by the client on the control stream:

```
FlowOpen = { "flow_id": uint, "target": tstr, "rel": tstr, "prio": uint?,
             "dl_ms": uint?, "dl_tr": tstr?, "dl_win": uint?,             ; rel=deadline
             "loss_ppm": uint?, "lat_ms": uint?, "ovh_ppm": uint?,        ; rel=lossy budget
             "fec": { "coder": tstr? }? }                                  ; rel=lossy
FlowResult = { "flow_id": uint, "ok": bool, "code": uint, "rel": tstr?,
               "dl_tr": tstr?, "dl_win": uint?, "fec": { "coder": tstr? }? }
```

`flow_id` is client-chosen from 1, unique per session, below 2^62; the device
refuses 0, larger ids, and an id already open or pending with `LIMIT_EXCEEDED`.
`rel` is REQUIRED and is one of `lossy`, `deadline` (an unreliable flow without
parameters is `lossy` with `loss_ppm = 1000000`). The device echoes `rel` when it
accepts. A device that does not know `rel` answers without it; the client MUST then
close the flow and report `RELIABILITY_UNSUPPORTED`. The device MUST reject
(`code = 13`) any flow toward a `tcp` service and any flow whose parameters violate
`reliability.md` section 5.1 or 6.1. `dl_tr` is `auto`, `stream` or `datagram`
(absent = `auto`); `dl_win` is as in `reliability.md` section 5.1.
`flow_close{flow_id}` ends a flow from either side.

### 8.2 Reserved flow id 0: kick datagram

A DATAGRAM frame whose payload is the single byte `00` (varint flow id 0) is the
path "kick" (`paths.md` section 9). It carries no application data, is never
metered and MUST be dropped by the receiver without any effect. All other
datagrams with an unknown flow id are also dropped.

### 8.3 Lossy and deadline flows

Datagram encodings in `reliability.md` sections 5.4 and 6.

## 9. Error codes

### 9.1 Session codes (QUIC application error codes / `code` fields)

`0 OK, 1 GRANT_INVALID, 2 GRANT_EXPIRED, 3 REVOKED, 4 TARGET_DENIED,
5 TARGET_UNREACHABLE, 6 LIMIT_EXCEEDED, 7 NO_PATH, 8 AUTH_FAILED, 9 INTERNAL,
10 BUSY, 11 DISABLED, 12 UNSUPPORTED, 13 RELIABILITY_UNSUPPORTED`.

Codes 10..12 are device-local reasons carried in the `ew.open` reply and
are never used as QUIC close codes before a session exists.

### 9.2 Stream-level codes

Application error codes on RESET_STREAM / STOP_SENDING: values 0..13 as above,
plus `0x100 DEADLINE_EXPIRED`, `0x101 MESSAGE_TOO_LARGE`, `0x102 SERVICE_CLOSED`
(the service endpoint closed, for example the workload stopped). Receivers MUST
map unknown values >= 0x100 to a generic stream error.

### 9.3 Service availability

A device exposes, for each application, a set of **services** `{name, protocol}`
with `protocol` in `tcp`, `udp`. The set is owned by the device's configuration
and is bound to a lifecycle (for workload forwarding: one running workload
generation). A device MUST:

- reject at open any grant whose `targets` are not all in the current set
  (`TARGET_DENIED`);
- bind the set when the session opens; services added to configuration later
  are NOT available to that session until it is re-issued as an upgrade after the
  binding includes them, and a binding that is revoked ends or shrinks the
  session (shrink: `grant.md` section 5);
- on binding end (workload stopped or replaced) close the session with
  `REVOKED` (no reacquisition under the same session).

## 10. `ew.open` request and reply

Request to the device's open subject (`control-plane.md` section 7): CBOR
`SignedGrant`, at most 64 KiB. Reply, CBOR or JSON with the same key names:

```
OpenReply = { "ok": bool, "code": uint, "reason": tstr, "ice": ICEInfo,
              "services": [ { "name": tstr, "protocol": tstr } ]? }
ICEInfo   = { "ufrag": tstr, "pwd": tstr, "candidates": [tstr] }
```

`services` is the device's current set restricted to the granted `targets` (so the
issuer can verify protocols; informative for the client). `code` is a section 9.1
code, 0 when `ok`. The device MUST refuse with `UNSUPPORTED` a grant version it does not
implement (this includes every grant whose signed `v` is neither 3 nor 5; a
device that predates v5 refuses v5 the same way), and MUST NOT reveal services that are not granted.

A device MUST ignore a replayed `ew.open` for a `sid` it has already opened
until that grant's `exp` passes.

## 11. Usage record

### 11.1 What is metered

Bytes are bytes: usage is the **application payload** carried for the customer and
nothing else. The device meters it at the stream / flow / message layer, per
direction and per path class, and signs those counts. Counts do not depend on FEC,
retransmission, acknowledgements, framing or keepalive.

| Direction (device view) | Counted | When |
|---|---|---|
| `rx` (client to service) | Reliable byte stream: bytes written to the service socket. Message streams, Deadline and Lossy: the payload length of each message delivered to the service, once | at delivery to the service (after FEC recovery and duplicate suppression) |
| `tx` (service to client) | Reliable byte stream: bytes read from the service socket and written to the QUIC stream. Messages: payload length of each message read from the service and accepted for sending, once | at first transmission attempt |

`tx` is counted at submission, not at confirmed delivery: the device cannot observe
delivery of a lossy datagram and a Deadline message that expires is still service
output. Messages refused locally (`MESSAGE_TOO_LARGE`, dropped before any byte was
sent) are not counted.

Never counted: UDP, IP, QUIC, TLS, ICE, STUN and TURN bytes; consent, keepalive and
the kick; the control stream (auth, hello, renew, stats, notices); `stream_open`
and `stream_result`; message length prefixes and the Deadline and fec2 datagram
headers; FEC parity; every retransmission at any layer (QUIC loss recovery,
Deadline resends, QUIC reset); acknowledgements; duplicates.

The path class (`kind`) of a byte is that of the selected pair when it is counted:
`direct`, `relay_udp` or `relay_tls`. The kind `nats` belongs to the internal
rescue application and never appears in a customer record. QUIC packet byte counters
(`wire_tx`, `wire_rx` in `stats`, device state, metrics) are diagnostics: they MUST
NOT be signed into, summed into or reported as usage. The mbps limit of the grant
(`limits.mbps`) throttles wire throughput and is independent of metering.

### 11.2 Record

JSON on the device's usage subject:

```
{"v":2,"sid","org","dev","seq","window_start","window_end","bytes":[{"kind","dir","n"}],"final"}
```

`v` MUST be 2. `kind` in `direct relay_udp relay_tls`, `dir` in `tx rx` from the
device's view; `n` is application payload bytes (section 11.1); `bytes` are deltas;
`window_start` and `window_end` are Unix seconds; `seq` starts at 0; a final record
is always emitted at close. Published at least every 60 s. Message id `<sid>:<seq>`.

Signed by the device identity: `"admrl-edgewire-usage"` || deterministic CBOR of the
record map without `sig` (keys `v sid org dev seq window_start window_end bytes
final`, `bytes` always an array, items `{kind, dir, n}`); both signatures
(`sig_ed25519`, `sig_mldsa65`). A device whose identity key is not ML-DSA-65
puts `sig_pq` (`{"alg", "kid", "sig"}`, `sig` standard base64, `grant.md`
section 1.3) in `sig` instead of `sig_mldsa65`; `v` stays 2 and the signed
bytes are unchanged. A verifier takes the device's key from its registry and
requires the form that key calls for. Vector: `vectors/identity_v2.json`. A verifier takes `org` from its own device
registry and MUST reject a record whose `v` is not 2 or that was signed under any
other domain string (in particular `edgewire-usage-v1`, whose `n` was QUIC packet
bytes). Vector: `vectors/usage.json`. Verifying backends must adopt this record
and domain string.

## 12. TURN REST credentials

`username = "<exp unix>:<sid>"`, `credential = base64(HMAC-SHA1(secret,
username))`. `exp` = mint time + TURN TTL (default 24 h, never less than grant
TTL + 5 min). Re-issue MUST NOT change `ice_servers`, so the credential has to
outlive every re-issue. Vector: `vectors/turn.json`.
