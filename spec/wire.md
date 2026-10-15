# EdgeWire wire format (grant v2; transport v1)

Normative companion to the RFC (`specs/edgewire.md`, sections 4 to 8). This file
describes exactly what the Go library puts on the wire. `vectors.json` holds the
machine-readable test vectors; `go test ./spec` fails if the Go implementation
drifts from them. Other-language ports must reproduce every value below.

All CBOR is RFC 8949. The Go side encodes with core deterministic encoding, but
verifiers never re-encode: signatures cover the exact received bytes. Decoders
must ignore unknown map keys (maps only gain keys), must reject duplicate keys,
and should cap nesting (8) and sizes (arrays 1024, maps 64).

## 1. Cryptography

| Item | Algorithm |
|---|---|
| Identity / issuer signature | Ed25519 **and** ML-DSA-65 (FIPS 204), both must verify |
| ML-DSA signing | deterministic variant, empty context string; domain separation is by message prefix |
| Public key sizes | Ed25519 32 bytes, ML-DSA-65 1952 bytes; signature 64 and 3309 bytes |
| TLS | 1.3 inside QUIC, ephemeral self-signed Ed25519 certificate per connection |
| TLS key exchange | client offers `SecP384r1MLKEM1024` (4589) only by default; device accepts it and `X25519MLKEM768` (4588) |
| Hash | SHA-256 |
| Key id (`kid`) | hex of the first 8 bytes of SHA-256(ed25519_pub || mldsa65_pub) |

Seeds for the test keys are in `vectors.json` (`seeds`): Ed25519 takes a 32-byte
seed, ML-DSA-65 takes a 32-byte seed (FIPS 204 `KeyGen_internal` xi).

## 2. Session ID

`^(ew|ssh|wx|wd)_[0-9a-f]{20}$`. Safe to splice into NATS subjects.

## 3. SignedGrant and Grant

The same key names are used when a SignedGrant or Grant crosses HTTPS as JSON
(byte strings base64 per Go `encoding/json`).

```
SignedGrant = { "kid": tstr, "grant": bstr, "sig_ed25519": bstr, "sig_mldsa65": bstr }
signed bytes = "edgewire-grant-v1" || grant        (grant = the CBOR bytes in the "grant" field)
```

Grant map keys (all present when encoding):

| key | type | notes |
|---|---|---|
| v | uint | must be 2; v1 only with explicit per-handler rescue compatibility |
| application | tstr | mandatory in v2; closed enum and exact scope/SID/target mappings below; must be absent in legacy v1 |
| sid | tstr | section 2 |
| org, dev | tstr | lower-case UUIDs |
| principal | tstr | `user:...` or `service_account:...` |
| scope | tstr | `standard` or `rescue`; must equal the scope of the trust-store entry for `kid` |
| client_pub, device_pub | map | `{"ed25519": bstr(32), "mldsa65": bstr(1952)}` |
| targets | [tstr] | 1 to 32 entries, each `^[a-z][a-z0-9_-]{0,63}$`, no duplicates |
| paths | map | `{"relay": bool, "nats": bool}`; relay=false forbids TURN servers in `ice_servers` |
| ice_servers | [map] | at most 8; `{"urls":[tstr], "username": tstr, "credential": tstr}`; URL schemes stun, stuns, turn, turns; TURN needs credentials |
| preset | tstr | `default`, `low-latency`, `bulk`, `rescue`; `rescue` iff scope is rescue |
| overrides | map | all optional: `max_idle_ms`, `keepalive_ms`, `stream_win_init`, `stream_win_max`, `conn_win_max`, `max_streams`; empty for rescue |
| limits | map | `{"mbps": uint, "streams": uint}`; streams at most 4096, 0 means 256 |
| nbf, exp | int | unix seconds; exp - nbf at most 3600; verifier tolerates 30 s skew |

Presets (section 7.4 of the RFC), milliseconds and bytes:

| | default | low-latency | bulk | rescue |
|---|---|---|---|---|
| max_idle_ms | 30000 | 15000 | 60000 | 30000 |
| keepalive_ms | 10000 | 5000 | 15000 | 10000 |
| stream_win_init / max | 512K / 6M | 256K / 2M | 1M / 16M | 256K / 2M |
| conn_win_max | 15M | 6M | 48M | 6M |
| max_streams | 256 | 256 | 64 | 64 |

Bounds after applying overrides: idle 10 s to 300 s; keepalive 2 s to 60 s and
below idle; stream window max at most 16 MiB, init at most max and at least
16 KiB; connection window max at most 64 MiB and at least the stream window max;
max_streams from 1 to the grant's `limits.streams` (default preset values are
clamped to it, explicit overrides above it are errors).

Renewal: a renewed grant must be identical except `nbf`/`exp`, and `exp` must not
shrink.

Application mappings (exact, case-sensitive): `workload-forward` / standard /
`ew_*` / named services excluding `ssh`, `exec`, `debug`; `admin-ssh` / rescue /
`ssh_*` / exactly `["ssh"]`; `workload-exec` / rescue / `wx_*` / exactly
`["exec"]`; `admin-debug` / rescue / `wd_*` / exactly `["debug"]`.
Unknown applications or inconsistent combinations are invalid, even with valid
signatures. The domain remains `edgewire-grant-v1`; signed `v` prevents old
v1-only verifiers from accepting v2. Renewal cannot change version/application.

Default decode/verify rejects v1. Explicit trusted per-handler rescue policy can
accept only the matching legacy rescue scope/prefix/single reserved target, with
no application key. It never permits customer forwarding or invents a signed
application. See [consumer migration contract](../docs/application-binding.md).

`vectors.json` -> `grant` pins the v2 payload, length, hashes and signatures;
the full grant bytes are in that JSON. Auth vectors bind the same v2 payload.

## 4. Signalling frames

NATS subjects: client publishes `cmd.<dev>.ew.<sid>.c2s` and subscribes
`edge.<dev>.ew.<sid>.s2c`; the device does the reverse. Each message is one CBOR map:

```
{ "t": "cand"|"restart"|"pkt"|"eof", "g": uint (ICE generation, omitted when 0),
  "cand": tstr, "ufrag": tstr, "pwd": tstr, "pkt": bstr }
```

- `restart{g, ufrag, pwd}`: ICE credentials for generation `g`. Both sides send one
  at generation 0 (the device's initial credentials also travel in the `ew.open`
  reply). A peer that sees `g` above its own restarts its agent, adopts `g` and
  answers with its own `restart` for `g`.
- `cand{g, cand}`: one trickled candidate (SDP candidate line); dropped when `g` is
  not the current generation.
- `eof{g}`: end of candidates for `g`.
- `pkt{pkt}`: one QUIC packet (NATS path only, `paths.nats` required; the device
  ignores `pkt` frames otherwise).
- The device replays its candidates when it first learns the client's credentials,
  because early trickle can precede the client's subscription.

### 4a. Path changes under a live session

The QUIC connection never sees a path change (section 5), so these keep every
stream and flow alive:

- **ICE restart / address change.** A restart gathers on the interface
  addresses present *now* (the Go library re-reads them on every gather; pion's
  default snapshots them once) and sends `restart` with a higher `g`. The
  selected pair moves to the new local address.
- **Mid-session fallback to NATS.** If the grant has `paths.nats` and ICE
  reaches `Failed` after having connected (or the agent dies), the side that
  noticed starts sending its QUIC packets as `pkt` frames. The other side
  switches its sending path on the first `pkt` frame it receives and stops its
  ICE agent. Both emit a `Degraded` session event. Without `paths.nats` the
  `pkt` frames are ignored and ICE recovery (`restart`) is the only repair.
  The switch is one-way: the session stays on NATS until it ends.

Vectors: `frames.signal_restart_cbor` = `a4616701617467726573746172746370776476303132333435363738393031323334353637383930316575667261676461626364`,
`frames.signal_pkt_cbor` = `a2617463706b7463706b7443010203`.

## 5. QUIC and TLS

- ALPN `edgewire/1` (standard scope) or `edgewire-rescue/1` (rescue scope); the
  device offers only the one matching the grant.
- Datagrams enabled. Unidirectional streams disabled. MaxIncomingStreams is
  `max_streams + 1` (the control stream is a bidirectional stream).
- The remote address QUIC sees is a fixed virtual UDP address, so the path under
  QUIC can change (ICE restart, NATS fallback) without a migration.
- Key exchange groups: only hybrid post-quantum groups (`SecP384r1MLKEM1024`,
  `X25519MLKEM768`, `SecP256r1MLKEM768`) are accepted in a configuration; a classical
  group in `Curves` is an error, not a downgrade.
- The TLS certificate is not the identity. Each side records SHA-256 of the peer
  certificate's SubjectPublicKeyInfo (DER) for Auth.

## 6. Control stream and Auth

Clients verify the `SignedGrant` against issuer keys they trust before dialling:
both signatures, the scope of the signing key, the validity window, and (when the
caller named them) that `grant.dev` is the requested device and `grant.scope` the
requested scope. Trust is configured as a JSON array of
`{"kid","scope","ed25519","mldsa65"}` (key halves in padded URL-safe base64, `kid` =
`KID(pub)`), the same document the backend serves. A client without a trust store
refuses to dial.

The first bidirectional stream the client opens is the control stream. Messages
are a 4-byte big-endian length followed by one CBOR map (max 256 KiB). Envelope:

```
Msg = { "t": tstr, "seq": uint?, "flow_id": uint?, "auth": Auth?, "hello": {"lib_version": tstr}?,
        "renew": SignedGrant?, "flow_open": {"flow_id","target"}?,
        "flow_result": {"flow_id","ok","code"}?, "stats": {"bytes_tx","bytes_rx","streams"}?,
        "notice": {"kind": tstr, "reason": tstr?}? }
t in: auth hello renew flow_open flow_result flow_close ping pong stats notice
notice.kind in: revoked expiring renewed renew_denied
```

The client sends `auth` first, the device verifies and answers with its own `auth`;
no other message and no data stream is processed before both verify. Then each side
sends `hello`.

```
Auth = { "role": "client"|"device", "sig_ed25519": bstr, "sig_mldsa65": bstr }
signed bytes = "edgewire-auth-v1" || role || sid || SHA256(grant bytes)
             || SHA256(signer's own certificate SPKI) || SHA256(peer's certificate SPKI)
             || ExportKeyingMaterial("edgewire auth v1", context = sid, length = 64)
```

`role` and `sid` are ASCII, no separators. The verifier uses `client_pub` for role
client and `device_pub` for role device, requires the role to be the expected
one, and builds the message with its own and peer SPKI hashes swapped. Failure
closes the connection with application error `AUTH_FAILED` (8).

Vector (`vectors.json` -> `auth`): role device, sid `ew_00112233445566778899`,
grant bytes from section 3, signer-local SPKI = 44 x 0x41, peer SPKI = 44 x 0x42,
exporter = bytes 0x00..0x3f.

```
message          = 65646765776972652d617574682d763164657669636565775f303031313232333334343535363637373838393952b5023fdd7ace3eb68bcb6b9065db8895b0d3f9ea7b4747ce8261ba51ab6e06b06b3f20c246db70a136e3ae4787d0df96db4f693d215c21883d3c19700fb276d5074cf3f88bd6d44f5a3eef6b5ce6c7cbe34e5f8811bd67a8a77cb7f82a7777000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
message sha256   = 8b26102ac0ac686d9b92cd33f47907bb73b5e70deeddb159f91017fde9cb3512
sig_ed25519      = c35d839488742d27b693782428cbf30fce548b2147d9d3b1efd65db60d6c2abba51c1500af9ac53fd3d3e8dd20dc0224eb6c74dd386e02b90504367294b2d80e
sig_mldsa65      : length 3309, sha256 9da1d4a13a2ca524642608b014d2bbf6e5415ff1841b7420650cb2695cd43d56
```

Other control messages:

- `ping{seq}` is answered by `pong{seq}`.
- `renew{signed_grant}` (client to device): device verifies against its trust store,
  checks it only moves the validity window, then answers `notice renewed` or
  `notice renew_denied`.
- `notice expiring`: device asks the client to renew (sent at two thirds of the TTL).
- `notice revoked`: best-effort courtesy before a close with `REVOKED`; the close code
  is authoritative. A device drops control messages beyond 100 per second.
- Close and denial text sent to the peer (`CONNECTION_CLOSE` reason, `renew_denied`
  reason) is a fixed string per code; detail stays in the sender's log. The device
  keeps listening after a connection fails Auth (up to the handshake timeout) so a
  stray or hostile handshake cannot end the session before the client arrives.
- `stats`: sent every 30 s with the sender's wire byte totals.
- The session ends at `exp` of the current grant with `GRANT_EXPIRED` (2).

## 7. Data streams

Each new bidirectional stream (client opened) begins with a framed
`StreamOpen = {"target": tstr, "prio": uint?}`. `prio` is the sender-side
scheduling priority (section 7a): absent or 0 normal, 1 low, 2 normal, 3 high,
4 critical. The device schedules its own writes on that stream with it. The device answers a framed
`StreamResult = {"ok": bool, "code": uint}` and then bytes flow both ways. A target
must be in `grant.targets` and in the device allowlist, otherwise `ok=false,
code=4`. Dial failures give code 5.

### 7a. Priorities

QUIC has no stream priority, so priority is enforced by each endpoint before
bytes reach QUIC. Weights are low 1, normal 4, high 16, critical 64. Competing
writers on one connection (streams, flows and the control stream, which is
always critical) share a 64 KiB round in proportion to their weights, with a
2 KiB floor per writer per round. A writer that is alone is not delayed. A
flow datagram that cannot get budget within 25 ms is dropped. Nothing about
this is visible on the wire except the optional `prio` fields; a peer that
ignores them still interoperates, it just schedules its own side as normal.
The `prio` in `stream_open` / `flow_open` is chosen by the peer, so the receiver
clamps it to high (3): critical is reserved for the control stream, and a peer
that sends 4 gets the same share as 3 for the replies the receiver schedules.

Vectors: `stream_open` `0000000da1667461726765746468747470`,
`stream_open_high` (`prio` 3) `00000013a2647072696f03667461726765746468747470`, `stream_result_ok`
`0000000ba2626f6bf564636f646500`, `stream_result_denied`
`0000000ba2626f6bf464636f646504`, `control_ping` (seq 7)
`0000000da261746470696e676373657107`.

## 8. Datagram flows

`flow_open{flow_id, target}` on the control stream (client chosen ids, starting at
1, unique per session, below 2^62; the device refuses 0, larger ids and an id that is open
or still awaiting its decision with `LIMIT_EXCEEDED`) is answered by `flow_result`. Datagram payload =
QUIC varint `flow_id` (RFC 9000 section 16) || bytes. Unknown flow ids are dropped.
`flow_close{flow_id}` ends a flow. Optional `flow_open` keys `prio` and `fec` are in 7a and 8a. Vectors: `datagram_flow_37` `257061796c6f6164`,
varint 15293 = `7bbd`, 494878333 = `9d7f3e7d`,
`flow_open` `00000032a2617469666c6f775f6f70656e69666c6f775f6f70656ea2667461726765746974656c656d6574727967666c6f775f696401`.

### 8a. FEC flows

`flow_open` may carry `prio` (as in section 7) and `fec = {"k": uint, "coder": tstr?}`
(`k` 2 to 16, `coder` defaults to `xor`). A device that supports FEC and knows the
coder answers `flow_result` with the same `fec` map. A device that does not (it
ignores unknown keys) answers without it, and the flow stays in the plain format
of section 8 in both directions. The client therefore never sends FEC frames
before it has seen the echo, and holds datagrams that arrive early until it has.

A flow with an agreed `fec` uses this datagram instead of the plain one, in both
directions (a flow without `fec` is unchanged):

```
varint flow_id || kind(1) || group(u32 BE) || index(1) || body
kind 0 data:   index = position in group (0..k-1), body = the application datagram
kind 1 parity: index = parity shard number (0 for xor), body = parity shard
```

The sender numbers data datagrams in groups of `k` starting at group 0, sends each
data datagram immediately, and after the `k`-th sends the parity shard(s) for the
group. A shard is `len(2, BE) || payload`, zero padded to the longest shard of the
group; the `xor` parity shard is the byte-wise XOR of the `k` padded shards. With
one parity shard the receiver rebuilds exactly one missing datagram per group.
Partial groups get no parity (no timer flushes them). Group numbers wrap at 2^32;
the receiver compares them modulo 2^32.

The receiver delivers in sequence order within the session, rebuilds a missing
datagram as soon as the group's parity and the other `k-1` datagrams are in, and
gives up on a gap after a local reorder window (default 20 ms) or when a datagram
arrives more than 32 groups ahead. Datagrams that arrive after their position was
given up are dropped. Overhead is `1/k` more datagrams plus 6 bytes of header
each; the parity datagrams are ordinary QUIC datagrams and are counted by the byte
meter like any other path bytes. Other coders (Reed-Solomon) use `kind 1` with
`index` as the shard number and a name in `fec.coder`; both ends must know it.

Vectors (`vectors.json`): flow 37, group 7, `k` 2, payloads `ab` and `cd`:
`datagram_fec_data` (index 1, `cd`) `25 00 00000007 01 6364`,
`datagram_fec_parity` `25 01 00000007 00 0000 0206`, `flow_open_fec`
(`prio` 4, `k` 2) and `flow_result_fec`.

## 9. Error codes (QUIC application error / `code` fields)

`0 OK, 1 GRANT_INVALID, 2 GRANT_EXPIRED, 3 REVOKED, 4 TARGET_DENIED,
5 TARGET_UNREACHABLE, 6 LIMIT_EXCEEDED, 7 NO_PATH, 8 AUTH_FAILED, 9 INTERNAL`.

Codes 10..12 are device-local rejection reasons carried in the `ew.open` reply
(section 9a); they are never sent as QUIC close codes before a session exists:
`10 BUSY` (device cannot take another session now), `11 DISABLED` (EdgeWire is
disabled on the device), `12 UNSUPPORTED` (scope or features not supported).

### 9a. `ew.open` request and reply

The request to `cmd.<dev>.ew.open` is the CBOR `SignedGrant`. The device replies
with CBOR (or JSON, same key names) `OpenReply = {"ok": bool, "code": uint,
"reason": tstr, "ice": ICEInfo}`. `code` is a section 9 error code (`0` when
`ok`); `ice = {"ufrag","pwd","candidates":[tstr]}` is the device's initial ICE
credentials and is only meaningful when `ok`.

## 10. Usage record

The record is JSON on NATS (CBOR with identical key names is also valid in the Go library):
`{"sid", "org", "dev", "seq", "window_start", "window_end", "bytes": [{"kind", "dir", "n"}], "final"}`;
`kind` in `direct relay_udp relay_tls nats`, `dir` in `tx rx` from the device's view.
Published with `Nats-Msg-Id: <sid>:<seq>`; `bytes` are deltas since the previous record.

Records are signed by the device identity. The JSON gains `"sig": {"sig_ed25519",
"sig_mldsa65"}` (byte strings; standard base64 in JSON, raw in CBOR). Signed message =
`"edgewire-usage-v1"` (17 ASCII bytes, no separator) || the deterministic CBOR (RFC 8949
4.2.1 core deterministic encoding: definite lengths, map keys sorted length-first then
bytewise) of the record map **without** `sig`, with `bytes` always an array (never null).
Keys: `sid org dev seq window_start window_end bytes final`; `bytes` items
`{kind, dir, n}`. Both signatures must verify under the device's `ed25519` / `mldsa65` public
key. The verifier must take `org` from its own device registry, not from the record; the
signature only proves which device produced the record. Vector: `usage` in `vectors.json`.

## 11. TURN REST credentials

`username = "<exp unix>:<sid>"`, `credential = base64(HMAC-SHA1(secret, username))`
with `exp` = mint time + `TURNTTL` (default 24 h, never less than grant TTL + 5 minutes). Renewal may not change `ice_servers`, so the credential must outlive every renewal; the grant and revocation bound the session, the credential only bounds relay allocation. Vector: secret `secret`, username
`1800001200:ew_00112233445566778899`, credential `0fQe/ceFmz4lgZtrMJf05k4N8rI=`.
