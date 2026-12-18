# Control plane: HTTP API and signalling transport

Normative for a third-party client (C0..C2) and for an issuer (I0). This
document specifies only what a customer client needs and what an issuer must
provide. Authorisation policy (who may open which device) is the platform's
business and is described only as observable behaviour.

Base URL: configurable, default `https://api.admrl.co`. All paths are under `/v1`.
Bodies are JSON (`Content-Type: application/json`). Byte strings in
SignedGrant are standard base64; public keys sent by the client use padded
URL-safe base64 (section 2.2).

## 1. Envelope and errors

Every response (success and failure) is
`{ "code": int, "msg": string, "data": any }`. Success is HTTP 2xx with the
payload in `data`. Failures set an HTTP status and put a machine identifier in
`data.error_code` where listed. A client MUST decide by HTTP status first, then by
`data.error_code`. Request bodies MUST be accepted up to 64 KiB (SignedGrants are
about 9 KB); a larger body is HTTP 413.

Common headers: `Authorization: Bearer <credential>`, `X-Organization-ID: <org uuid>`
and `Content-Type`. Responses carrying credentials have `Cache-Control: no-store`.
Management API calls do not negotiate the transport specification; authentication,
authorization and request validation apply without a spec header. Wire versions
and signed grant schemas remain strictly validated independently.

Statuses: 400 invalid request (`bad_request`, `invalid_grant`), 401 not
authenticated, 402 account locked, 403 forbidden (`forbidden`, `out_of_scope`,
`edgewire_not_entitled`, `unsupported_credential`), 404 (`not_found`,
`no_device_identity`, `target_not_configured`), 409 (`device_unsupported`, `client_upgrade_required`,
`target_not_configured` when the device refuses), 413, 429 (`too_many_sessions`,
`limit_exceeded`, `device_busy`, `too_many_tokens`, `upgrade_limit`), 500
(`grant_rejected`: an issuer bug), 502 (`device_rejected`), 503 (`unavailable`),
504 (`device_unreachable`).

## 2. Common types

### 2.1 SignedGrant (JSON)

`{ "kid": string, "grant": base64, "sig_ed25519": base64, "sig_mldsa65": base64 }`

### 2.2 ClientPub

`{ "ed25519": string, "mldsa65": string }`: the client's ephemeral session
public key halves, padded URL-safe base64 (RFC 4648 section 5 with `=`).
The reference SDK's session keys are ML-DSA-65, so a grant stays v3 unless the
device key is not ML-DSA-65 (`grant.md` 1.3).

### 2.3 Service

`{ "name": string, "protocol": "tcp"|"udp" }`.

## 3. Token exchange

`POST /v1/edgewire/token`, `Authorization: Bearer <credential>`, header
`X-Organization-ID`.

Accepted credentials: any credential the platform resolves to a user or service
account principal for that organisation (portal session, CLI token, personal API
token, service account credential; the exact header forms are those of the
platform's API reference security schemes). An already-exchanged `admrl_ew_` token
is NOT accepted here. The SDK sends only CLI tokens and service-account JWTs
(obtained via `POST /v1/oauth/token`, `client-api.md` section 2.1.2); it never
sends a personal API token.

Request (optional body):
```
{ "devices": [uuid]?, "targets": [string]?, "ttl_seconds": int? }
```
`devices` and `targets` only narrow what the token can open. `ttl_seconds`
default 3600, maximum 86400; the token never outlives its source credential.

Response `data`:
```
{ "token": "admrl_ew_...", "id": string, "expires_at": RFC3339,
  "subject": { "kind": "user"|"service_account", "id": string, "display": string? },
  "scope": { "organisation_id": uuid, "devices": [uuid], "targets": [string] } }
```
The token is shown once. A subject holds at most 100 live tokens (429
`too_many_tokens`). Errors: 400 `bad_request`, 401, 402, 403
`unsupported_credential`.

`DELETE /v1/edgewire/token/{id}` revokes a token and its live sessions
(same auth as the exchange). The SDK requests `ttl_seconds: 900` and revokes the
tokens it minted when its client closes, which keeps a subject well below the
live-token limit. `subject.id` is the principal id used in the client
pool key.

## 4. Session API

All calls in this section require `Authorization: Bearer admrl_ew_...` and
`X-Organization-ID`. Every call re-runs the platform's authorisation for the token's
subject; the token's scope is only an additional bound.

### 4.1 Open

`POST /v1/edgewire/sessions`

```
Request {
  "device_id": uuid,
  "targets": [string],           // exactly the services requested, 1..32
  "preset": string?,             // "default" | "low-latency" | "bulk"
  "overrides": object?,          // grant overrides, validated by the issuer
  "client_pub": ClientPub,
  "nats_pub": string,            // client's ephemeral signalling public key (NKey user public key)
  "liveness": string | object?,  // "fast" (default) | "economy" | { ice_keepalive_ms, ice_disconnected_min_ms, ice_disconnected_max_ms, restart_grace_ms }
  "versions": [uint]?            // grant versions the client verifies, e.g. [3, 5]; absent means [3]
}
```

`versions` lets the issuer refuse up front instead of minting a grant the client
cannot read: when the device's key (or the client's) calls for a grant version
(`grant.md` 1.3) that `versions` does not list, the issuer answers 409
`client_upgrade_required` before asking the device. The issuer MUST accept the
field (and ignore versions it does not know) before any client sends it.

The issuer MUST mint exactly `targets` (never more) as a grant v3, or v5 when a key
calls for it (`grant.md` 1.3). It resolves
`liveness` to the three numbers of `paths.md` section 7.1, validates their ranges
(400 `bad_request` when out of range) and MAY clamp them toward Economy by policy
(for example for a device on a metered link); the signed `liveness` in the grant is
authoritative. A device that cannot open a v3 grant (an agent that predates this
specification answers `UNSUPPORTED`) is reported as 409 `device_unsupported`, with
a `msg` telling the user to update the device agent.

```
Response data {
  "session_id": string, "device_id": uuid, "device_name": string?, "org_id": uuid,
  "signed_grant": SignedGrant,
  "issuer_cert": SignedObject?,  // certificate of the grant's signing key (trust.md section 7)
  "device_ice": { "ufrag": string, "pwd": string, "candidates": [string] },
  "services": [Service],         // the requested services with their protocols
  "nats_urls": [string], "nats_jwt": string, "inbox_prefix": string,
  "expires_at": RFC3339,
  "lan_available": bool?         // lan.md 3.2.1: the client may keep a LAN credential
}
```

Errors, in addition to section 1: 403 `edgewire_not_entitled` (checked after
authorisation, so an unauthorised caller learns nothing about the device); 404
`target_not_configured` before the device is asked; 409 `device_unsupported`,
409 `client_upgrade_required` (section 4.1 `versions`),
409 `target_not_configured` (the device refused); 429 `too_many_sessions`
(per-device concurrent session cap), `device_busy`, `limit_exceeded`; 504
`device_unreachable`.

### 4.2 Services in the response

`services` lets a client reject an invalid reliability class before dialling
(`reliability.md` section 2). A client MUST still handle a later device refusal.

### 4.3 Renew

`POST /v1/edgewire/sessions/{sid}/renew`
```
Request  { "signed_grant": SignedGrant, "nats_pub": string? }
Response { "signed_grant": SignedGrant, "issuer_cert": SignedObject?, "expires_at": RFC3339, "nats_jwt": string? }
```
The issuer verifies its own signature on the presented grant, re-runs the
session-opening authorisation for every target in it, and returns a successor
(`grant.md` section 5). The presented grant is the last one the client's device
accepted and may be older than the highest issued revision (a rejected upgrade or
a successor lost in transit leaves the device behind); it is the base for the
immutable fields and the targets, and the new `rev` is the recorded highest + 1,
never presented `rev` + 1. Because every presented target is re-authorised, an
older superset gains nothing. The issuer records the new highest `rev` and the
target set of the grant it minted. The result is: same targets when all still authorised (renewal), or a
non-empty subset when some were removed from the device's configuration or the
token's scope (shrink). It returns 400 `invalid_grant` when the presented grant is
not the issuer's, is not for this session (`sid` or `principal`), or claims a `rev`
above the highest recorded for the session, 403 when access is gone, 404 when the session is unknown or not the caller's. `nats_jwt` is
returned when `nats_pub` is supplied.

### 4.4 End

`DELETE /v1/edgewire/sessions/{sid}`: the caller's own session; the issuer
tells the device to close it. 404 for other users' sessions. Idempotent success.

### 4.5 Upgrade

`POST /v1/edgewire/sessions/{sid}/upgrade`
```
Request  { "signed_grant": SignedGrant,      // the last grant the client's device accepted
           "add_targets": [string],         // 1..8 services not in that grant
           "nats_pub": string? }
Response { "signed_grant": SignedGrant,      // successor, same sid, rev = recorded highest + 1
           "issuer_cert": SignedObject?,    // as for open
           "expires_at": RFC3339, "nats_jwt": string?,
           "services": [Service] }          // protocols of the added services
```
The issuer MUST: (1) find a live session of this principal (another principal's is
404); (2) verify its own signature on `signed_grant`, that it is for this session
and principal, and that its `rev` is not above the highest recorded for the
session (an older accepted grant is fine and is the base for the union); (3) run the full authorisation for opening a session restricted to
`add_targets` on this device: permission on the device, organisation entitlement,
account state, device identity, token scope, existence of each service in the saved
workload configuration, per-session limits; (4) refuse if the resulting set would
exceed 32 services or the session record already counts 16 issued upgrades (429 `upgrade_limit`);
(5) mint the successor with every field byte-equal to the presented grant except
`rev` (recorded highest + 1), `nbf`, `exp` and `targets` (the sorted union), and record the new
target set and revision on the session record; (6) rate-limit upgrades to one per
second per session. Errors as for open plus 404 `target_not_configured`, 403
`out_of_scope`, 400 `invalid_grant`. The device is told nothing; the client
delivers the grant on the control stream (`wire.md` section 6.4).

### 4.6 Trust

`GET /v1/edgewire/trust` (authenticated) returns `data`: a `TrustBundle`
(`trust.md` section 7) in JSON: `{ "root_kids", "issuer_certs", "revocations",
"legacy", "server_time" }`. `legacy` is the pre-chain array of
`{ "kid", "scope", "ed25519", "mldsa65" }` (padded URL-safe base64 halves, `kid`
equal to `KID(pub)`) and is served until the retirement of `trust.md` section 8.
A client trusts nothing in the bundle by itself: certificates and lists are
verified against the client's embedded roots (`trust.md` sections 3.2 and 4.2) and
`legacy` entries are informative (a client MAY warn when it does not trust one).
Clients use the endpoint to refresh certificates and revocation lists ahead of
offline use. A customer client MUST ignore every `rescue` object in it.

`issuer_cert` in the open, renew and upgrade responses is the certificate of the
key that signed `signed_grant`; it is absent only while that key is a legacy entry
without certificate. A client MUST verify it (`trust.md` section 3.2) before the
grant and MUST reject a grant whose `exp` exceeds the certificate `exp`
(`trust.md` section 3.3). Every grant-signing key's certificate MUST also be in the
bundle.

## 5. Issuer obligations (I0)

- Record each session before telling the device (so a revocation racing the open
  finds it) with `sid`, device, organisation, principal, token id, target set,
  current `rev`, expiry.
- Bind usage attribution (`sid` -> organisation) durably before the device opens.
- Accept only usage records of `v` 2 (`wire.md` section 11); their `bytes` are
  application payload bytes.
- Revoke: when a principal's access is removed, a token is revoked, the device
  moves organisation, or the session is ended, publish the close message
  (section 7) for the `sid`.
- TURN credentials per `wire.md` section 12 only when the organisation is entitled to
  relay; otherwise `paths.relay = false` and no TURN entry.
- Session cap per device for customer sessions, enforced atomically with the
  record insert.
- Sign only with keys trusted per `trust.md` (certified or legacy), never past the
  signing key's certificate `exp` (`trust.md` section 7), and serve the
  certificate in band and in the bundle.

## 6. Trust file format

JSON array of trust entries, normative definition in `trust.md` section 5.3:

```
[ { "kid": "...", "scope": "standard", "role": "root",
    "ed25519": "<b64url>", "mldsa65": "<b64url>" },
  { "kid": "...", "scope": "standard",             // role absent = "issuer" (legacy)
    "ed25519": "<b64url>", "mldsa65": "<b64url>", "not_after": 1798761600 } ]
```

Padded URL-safe base64. `kid` MUST equal `KID(pub)`. `role` is `root` or `issuer`
and defaults to `issuer`, so a pre-chain file keeps its meaning (every entry a
directly trusted issuer key). At most 2 roots per scope; an empty array, a KID
listed twice, an unknown `role` or member MUST be rejected. Overlapping issuer
entries and two roots (rotation) are allowed. Embedded sets, the
`ADMRL_EDGEWIRE_TRUST` file and explicit trust bytes all use this format; an
override replaces the embedded set entirely.

## 7. Signalling transport (NATS)

Signalling in this version is NATS. Only this section is specific to it:
HTTPS or WebSocket signalling is a possible later addition that would replace
section 7 alone; the data plane (`wire.md`, `reliability.md`, `paths.md`) and the
grant do not depend on the signalling transport. A client needs only the following.

### 7.1 Subjects

| Subject | Direction | Content |
|---|---|---|
| `cmd.<dev>.ew.<sid>.c2s` | client publishes, device subscribes | signalling frames (`paths.md` section 4), CBOR |
| `edge.<dev>.ew.<sid>.s2c` | device publishes, client subscribes | same |
| `cmd.<dev>.ew.open` | issuer -> device, request/reply | SignedGrant -> OpenReply (`wire.md` section 10) |
| `cmd.<dev>.ew.close` | issuer -> device | payload = `sid`; empty = all sessions of the device |

`<dev>` is the device UUID, `<sid>` the session id. The last two are not
available to clients.

### 7.2 Client connection

Connect to `nats_urls` over TLS 1.3 with hybrid key exchange where the stack
supports it (`X25519MLKEM768` preferred), custom inbox prefix `inbox_prefix`,
user JWT `nats_jwt`, signing nonces with the private key of `nats_pub`. The JWT
permits exactly: publish `cmd.<dev>.ew.<sid>.c2s`; subscribe
`edge.<dev>.ew.<sid>.s2c` and the inbox prefix; at most 16 subscriptions;
publishing to `edge.>`, `backend.>`, `$JS.>` is denied. Frames are small (< 2 KiB).

### 7.3 JWT lifetime and rotation (REQUIRED for C2)

The user JWT lives for about the grant lifetime (about 15 minutes). The server
disconnects a client whose JWT has expired. Therefore:

- The client MUST authenticate through a callback that reads the *current*
  JWT from shared state, not a value fixed at connect time.
- Every successful `renew` or `upgrade` response carrying a non-empty `nats_jwt`
  replaces that state, after the response's grant has passed `grant.md`
  section 5 checks.
- A reconnect (including the forced reconnect on network change) uses the
  latest JWT. A short disconnect at JWT expiry (about 1 s) is expected and
  harmless. Reconnect policy: wait 200 ms (not measured), exponential backoff to 2 s, give
  up after 2 min and treat as `session_lost` only if the data path is also
  down.
- On reconnect the client re-subscribes; frames published while disconnected are
  buffered by the client and sent after re-subscription.

## 8. Device-side contract (D0) for the control plane

The device holds a NATS connection with permission to subscribe `cmd.<dev>.>` and
publish `edge.<dev>.>` and `backend.<dev>.>`. It answers `ew.open` within 5 s,
treats `ew.close` as best-effort immediate close of the `sid` (or all sessions),
verifies every payload against its trust set, and refuses oversized payloads
(64 KiB). It signs NATS nonces with its NATS key, so it MUST refuse nonces that
are long or contain bytes outside base64url (a hostile server must not obtain
signatures over chosen content). The device trust set is delivered by the platform's
device-authentication responses as a `TrustBundle` (`trust.md` section 7) verified
against the device's embedded roots; that transport is not specified here.

## 9. Rescue and internal endpoints (out of scope)

The endpoints that issue `admin-ssh`, `workload-exec` and `admin-debug` sessions,
their grants and the packet relay are internal and not part of this
specification. Customer clients MUST NOT call them.
