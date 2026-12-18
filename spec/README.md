# EdgeWire specification (ALPN `edgewire`, signed grant schemas 3 and 5)

Status: unreleased specification candidate. Design rationale is informative.

This directory is the normative, language-neutral definition of EdgeWire. The Go
library is the reference implementation; it is not the specification. An
independent implementation (Rust, Python, C) that follows these documents and
passes the vectors in `vectors/` MUST interoperate with the reference
implementation, an Admiral backend and an Admiral device agent.

## 1. Documents

| File | Defines | Audience |
|---|---|---|
| `wire.md` | QUIC/TLS profile, control stream, message catalogue, stream and datagram formats, timers, error codes, usage record (application-payload metering), TURN credentials | client, device |
| `grant.md` | Grant format, signing, verification, renewal, target upgrade and shrink | client, device, issuer |
| `trust.md` | Root keys, issuer certificates, revocation lists, trust entries and migration from directly trusted issuer keys | client, device, issuer |
| `lan.md` | Offline LAN sessions (ALPN `edgewire-lan`): device certificate, LAN credential, LAN Auth, keyed mDNS discovery, client decision rule and credential store | client, device, issuer |
| `reliability.md` | Reliable / deadline (stream and datagram transports) / lossy delivery classes, service-protocol compatibility, on-wire encoding, FEC control | client, device |
| `transport.md` | Sender-local congestion control, strict queue expiry, bandwidth admission and behavioural conformance tests | client, device |
| `paths.md` | ICE/TURN policy, signalling frames, generations, liveness profiles, failover behaviour, timers and measured targets | client, device |
| `client-api.md` | Behavioural contract every client SDK must honour (open, connection semantics, errors, pooling, lifecycle) | SDK authors |
| `control-plane.md` | Backend HTTP endpoints, DTOs, token exchange, NATS subjects and JWT rotation | SDK authors, backend |
| `vectors/` | Machine-readable test vectors and the conformance case list | all |

This specification stands alone. Peers must use the exact customer protocol
and signed schemas defined here; unsupported protocols fail closed.

## 2. Keywords

The words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT,
RECOMMENDED, MAY and OPTIONAL are to be interpreted as in RFC 2119 and RFC 8174
when, and only when, they appear in capitals. Text marked "Informative" has no
conformance weight. Numbers are decimal unless prefixed `0x`. "Byte string"
fields are CBOR `bstr` in CBOR and standard base64 in JSON unless a document
says padded URL-safe base64.

## 3. Roles and conformance levels

Roles: **client** (application side), **device** (agent side, terminates QUIC and
dials the service), **issuer** (backend: authorises, signs grants, delivers them
to the device), **relay** (TURN, unmodified RFC 8656).

| Level | Role | Requires |
|---|---|---|
| C0 Client core | client | grant verification, ICE (direct), QUIC/TLS profile, Auth, reliable byte streams to tcp services, control-plane session open/close |
| C1 Client messages | client | C0 plus message-framed reliable streams, deadline flows (both transports), lossy flows with FEC |
| C2 Client resilient | client | C1 plus TURN UDP and TURNS TCP, generations and restart (including glare), interface watch, liveness profiles, kick, grant renewal and upgrade, token refresh, JWT rotation |
| D0 Device core | device | grant verification, Auth, stream and flow service dispatch, usage records |
| D1 Device full | device | D0 plus every reliability class and both Deadline transports, grant update, interface watch, device-initiated restart, payload metering |
| I0 Issuer | issuer | grant minting, renewal, upgrade, the endpoints in `control-plane.md` |

A claim of conformance MUST name the level and the spec version. A client
claiming C2 MUST pass every vector and every case in `vectors/CASES.md` marked
C0..C2.

## 4. Out of public conformance scope

The following exist in the reference implementation and in Admiral but are
INTERNAL. They are not specified here, implementations MUST NOT depend on them
and the public API MUST NOT expose them:

- Scope `rescue` and the applications `admin-ssh`, `workload-exec`, `admin-debug`
  (ALPN `admrl-rescue`, SIDs `ssh_`, `wx_`, `wd_`), including stdio targets
  and their framing. Rescue is a distinct private protocol.
- The NATS packet relay (`pkt` signalling frames, the rescue grant `paths.nats`), used only for
  rescue and internal organisations.
- The `rescue` scope roots and certificates (their format is that of `trust.md`;
  their keys and bounds are internal).

Where this specification must mention them (for example a grant field that
exists for them) the text says "internal". Verifiers MUST still reject internal
values in a customer context as stated in `grant.md`.

## 5. Versioning

Three independent version axes:

1. **Grant version `v`** (signed integer in the grant). 3 and 5 are the customer
   grant schemas (5 carries keys with their algorithm, `grant.md` section 1.3).
   A verifier MUST reject a grant whose `v` is neither. A client advertises the
   versions it verifies in the session request (`control-plane.md` 4.1).
2. **Transport** = the QUIC ALPN `edgewire`. It is the only customer ALPN; a
   client and a device offer exactly it, and any other ALPN fails the handshake.
3. **Document revision** (this document set): backwards-compatible clarifications and
   additive CBOR keys. Receivers MUST ignore unknown CBOR map keys in control,
   open and signalling messages and MUST NOT ignore unknown keys inside a signed
   grant (they are covered by the signature and rejected by `grant.md` section
   3 rule 1). Control-plane authentication is independent of transport version validation.

New optional features are advertised in `hello.caps` (wire.md section 6) and
MUST NOT be used toward a peer that did not advertise them.

## 6. Encoding rules common to every document

- CBOR is RFC 8949. Encoders SHOULD use core deterministic encoding (4.2.1).
  Verifiers of signatures MUST use the exact received bytes and never
  re-encode.
- Decoders MUST reject duplicate map keys, nesting deeper than 8, arrays
  longer than 1024 and maps with more than 64 entries.
- Integers on the wire are unsigned unless stated. Timestamps are Unix seconds
  (grants and usage windows).
- Text strings are UTF-8. Identifiers (`sid`, `dev`, `org`, service names)
  are ASCII as constrained in `grant.md`.
- Lengths-prefixed frames use big-endian fixed-width length prefixes; QUIC
  variable-length integers (RFC 9000 section 16) are written "varint".
- Every signature is domain separated by an ASCII prefix; prefixes are listed in
  `grant.md` and `wire.md` and MUST NOT be reused for any other message.

## 7. Cryptography summary

Hybrid identity: Ed25519 and ML-DSA-65 (FIPS 204, deterministic, empty context);
both signatures MUST verify. A client or device identity MAY hold ML-DSA-87
instead of ML-DSA-65 (`grant.md` section 1.3). TLS 1.3 inside QUIC with hybrid post-quantum key
exchange only (`SecP384r1MLKEM1024`, `X25519MLKEM768`; a classical-only
negotiation MUST fail). Hash: SHA-256. Details in `wire.md` section 1.
