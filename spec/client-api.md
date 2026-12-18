# Client API behavioural contract

Normative for every client SDK (conformance levels C0..C2). The contract is
language-neutral: names are logical; an SDK maps them to its idioms (futures,
exceptions, result types). Section 10 shows the Go reference signatures as an
informative example only.

## 1. Goals

An application opens a connection to a named service on a device with one call
and receives a bidirectional channel. Everything else is the SDK's business:
credential exchange and refresh, key generation, trust roots, signalling,
path selection, renewal, signalling-credential rotation, failover, session
reuse, session end and typed errors. No part of this list may require action by the
application, and none of it may leak into the public API surface beyond the
optional diagnostics of section 8.

## 2. Open

### 2.1 Inputs

| Input | Req | Default | Meaning |
|---|---|---|---|
| `device` | yes | | device UUID |
| `org` | no | resolved (below) | organisation UUID (sent as `X-Organization-ID`); after resolution it is required |
| `service` | yes | | name of a service from the device's workload configuration |
| `reliability` | no | Reliable | `Reliable`, `Deadline(D)`, `Lossy(L, T[, O])` (`reliability.md`) |
| `priority` | no | normal | low, normal, high (critical is not offered) |
| `credential` | no | resolution chain (below) | bearer credential (`admrl_ew_` EdgeWire token, `admrl_cli_` CLI token, service-account JWT) or a service-account key document (section 2.1.2) |
| `api_url` | no | resolved (below) | control-plane base URL |
| `path_policy` | no | auto | auto, direct-only, relay-only (`paths.md` section 3) |
| `deadline_transport` | no | auto | Deadline only: `auto`, `stream`, `datagram` (`reliability.md` section 5.2) |
| `liveness` | no | Fast | `Fast` (keepalive 500 ms, disconnected 1.5 s, grace 250 ms), `Economy` (2 s, 5 s, 1 s) or explicit durations within `paths.md` section 7.1 bounds |
| `pool_idle` | no | 30 s | how long an unused pooled session stays open (0 = close at once) |
| `logger` | no | silent | diagnostics sink; MUST NOT receive secrets |
| `lan` | no | auto | `auto`, `never`, `only`: when LAN sessions are used (`lan.md` section 6.1). `auto` without a stored LAN credential covering (device, service) is exactly the cloud Open |
| `lan_addr` | no | none | explicit device address `host[:port]` tried when discovery gets no answer (`lan.md` section 5.3) |
| `lan_dir` | no | resolved (`lan.md` 6.3) | LAN holder key and credential store (client-wide) |

### 2.1.1 Credential, organisation and API resolution

The credential is resolved first, from the first source in this fixed order that
yields one:

1. the `credential` input;
2. environment variable `ADMRL_TOKEN`;
3. `ADMRL_SERVICE_ACCOUNT_KEY` (inline key document) or
   `ADMRL_SERVICE_ACCOUNT_KEY_FILE` (path to a key file); setting both is
   `invalid_argument`;
4. the mounted workload credential: the key file named by `ADMRL_CREDENTIALS_FILE`,
   else `/admrl/secrets/edgewire/credentials.json` when it exists (deliver the
   key as a configuration secret file at that path; the agent bind-mounts
   `/admrl/secrets` read-only into every workload);
5. the admrl CLI login (section 2.1.3), read-only.

In sources 1 and 2 a value that parses as a JSON object is a key document;
anything else is a bearer credential. Service accounts deliberately precede the
CLI login, so a machine holding both never silently acts as the human. A source
that is present but malformed (unreadable file, invalid JSON, wrong `type`,
missing `client_id`/`client_secret`) fails `invalid_argument`; it MUST NOT fall
through to the next source. When no source yields a credential, `Open` fails
`not_authenticated` with a reason listing each source tried and why it was
skipped (for example `CLI login is for https://other`, `CLI login expired: run
admrl login`); the reason never contains a secret.

The organisation is the `org` input, else `ADMRL_ORG`, else the key document's
`organisation_id`, else the CLI login's saved `org`. The API URL is the `api_url`
input, else `ADMRL_API`, else the key document's `api`, else the CLI login's
`api`, else `https://api.admrl.co`. The CLI login is used only when its `api`
equals the API resolved from the earlier sources; when none of them names an API
the CLI login's `api` is adopted. Every source is subject to the same URL rules
(https, or http to a loopback host; no userinfo, query or fragment). Device and
organisation UUIDs are validated before any network use (`invalid_argument`).

Personal API tokens (`X-API-Token-ID`/`X-API-Secret-Key`) are not an SDK
credential: humans use the CLI login, machines use service accounts.

### 2.1.2 Service-account key format (normative)

```
{ "type": "admrl_service_account_key",
  "api": "https://api.admrl.co",
  "organisation_id": uuid,
  "service_account_id": "sa_...",
  "key_id": string,
  "client_id": "saci_...",
  "client_secret": "sacs_..." }
```

`type`, `client_id` and `client_secret` are required; `api` and
`organisation_id` feed resolution (a service account has a single home
organisation); unknown fields are ignored. The SDK obtains a JWT with
`POST {api}/v1/oauth/token`, JSON body
`{"grant_type":"client_credentials","client_id":...,"client_secret":...}`; the
response is plain OAuth JSON (not the API envelope):
`{"access_token", "token_type":"Bearer", "expires_in", "expires_at"}`. The JWT is
cached per API URL and `client_id`, refreshed when fewer than 5 minutes remain,
and refreshed once when the token exchange rejects it with `401`. An OAuth
`invalid_client` (or `401`) surfaces as `not_authenticated` with the reason
`service account key was rejected`.

### 2.1.3 CLI login store (read-only contract)

The admrl CLI writes its login to `$ADMRL_CONFIG_DIR/credentials.json`, else
`<user config dir>/admrl/credentials.json` (atomic temp file and rename, mode
0600):

```
{ "api": url, "token": "admrl_cli_...", "user_id": string,
  "expires_at": RFC3339, "org": uuid?,
  "edgewire": [ { "api": url, "org": uuid, "token": "admrl_ew_...",
                  "id": string, "expires_at": RFC3339 } ] }
```

An SDK MAY read this file. It MUST NOT write or lock it and MUST NOT start an
interactive login. The login is valid only while now + 1 minute is before
`expires_at`. If an `edgewire` entry matches the resolved API (trailing `/`
ignored) and organisation and has at least 5 minutes of life, the SDK uses that
token directly without an exchange; otherwise it exchanges the `admrl_cli_`
token.

### Optional transport overrides

Applications MAY override the sender-local congestion controller, priority,
liveness profile, path policy, fixed FEC strength, rate cap and receiver-local
window ceiling. Unspecified settings MUST retain adaptive behaviour rather than
select a fixed link-speed class. A local cap MUST NOT raise any signed grant cap.
An unsupported override MUST fail explicitly, not silently be ignored. Fixed FEC
and rate overrides are local sender policy, NOT signed grant fields. The Go
engine exposes client/server `FixedFEC` (K=2..64, M=1..64; zero is adaptive) and
`LocalRateMbps` (zero disabled; positive egress-only Mbps, no greater than the
signed limit). The signed ingress/egress limiter remains in force. A pinned
Cauchy code MUST respect the flow overhead and latency limits; an infeasible
code emits no parity and reports budget_unmet instead of silently selecting a
different strength. Clean feedback MUST NOT turn a pinned code off. L=1 stays
unprotected. Per-group k/m is carried by the existing fec2 format; no local
option is negotiated in FLOW_OPEN. The retired `WithFEC` remains rejected.
Controller and window ceiling map to client/server options, priority to
stream/flow options, path policy to client options, and liveness bounds to the
signed grant; see `../API.md`. No new grant fields are introduced.

SDKs MAY accept further inputs (HTTP client, injected network, token cache,
time source for tests). They MUST NOT require them.

### 2.2 Algorithm

`Open` MUST behave as follows; the deadline of the caller covers all steps up to
and including step 9 and does not limit the later life of the connection.

1. Validate inputs and resolve credential, organisation and API URL (section
   2.1.1). Unknown reliability, `deadline_transport` or `liveness`, or an out-of-range
   parameter, fails with `invalid_argument` before any network use.
2. Resolve the principal token: an `admrl_ew_` credential (supplied, or cached
   by the CLI) is used as is; otherwise obtain an EdgeWire token via
   `POST /v1/edgewire/token` (`control-plane.md` section 3), scoped to the device
   with `ttl_seconds: 900`, authenticated by the bearer credential or the
   service-account JWT (section 2.1.2); reuse a cached token while at least 5
   minutes of life remain. Concurrent Opens MUST NOT mint duplicate JWTs or
   tokens. The client remembers the ids of tokens it exchanged; on client
   shutdown, after its sessions end, it SHOULD revoke the unexpired ones with
   `DELETE /v1/edgewire/token/{id}` using the same parent credential, bounded by
   a 2 s total timeout, errors ignored. Tokens it did not mint (supplied or
   CLI-cached `admrl_ew_` tokens) are never revoked.
3. Compute the pool key (section 6). Join or create the pooled session. Only
   one session establishment per key may be in flight.
4. For a new session: generate an ephemeral hybrid keypair and a signalling
   keypair (never persisted), `POST /session` requesting exactly `[service]` with the requested `liveness`,
   verify the returned grant (`grant.md` section 3 including client rules),
   connect signalling with the returned credential, run ICE, QUIC and Auth.
5. For an existing session whose grant does not include `service`: perform the
   grant upgrade (section 6.4) before continuing.
6. Check the class against the service protocol (`reliability.md` section 2); fail
   with `reliability_unsupported` before opening anything when the protocol is known.
7. Open the stream or flow with the priority and class parameters.
8. On any failure after a new session was created for this Open and no other Open
   uses it, close the session and end it at the control plane.
9. Return the connection (section 3).

Control-plane calls use ordinary authenticated HTTP requests (`control-plane.md` section 1);
they do not negotiate the transport specification.

A request that fails with a token rejection (`401`) MUST be retried exactly once
with a freshly exchanged token; further rejections surface `not_authenticated`.

### 2.3 Cancellation

If the caller cancels or times out during `Open`, the SDK MUST release anything
it created for that call and MUST NOT leave a pooled session that no one uses
and that was created for it open longer than `pool_idle`.

## 3. Connection

A connection has: read, write, close, per-direction deadlines or timeouts,
local/remote descriptive addresses, and diagnostics (section 8). It is safe for
concurrent use by one reader and one writer; concurrent writers are serialised.

| Class / service protocol | Kind | Read | Write | Boundaries |
|---|---|---|---|---|
| Reliable / tcp | byte stream | returns available bytes, then EOF after peer half-close | blocks on flow control; partial writes are not reported without error | none |
| Reliable / udp | message stream | returns exactly one message per call; if the buffer is smaller the message is consumed and the call reports `short_buffer` | one call = one message, at most 65507 bytes | preserved |
| Deadline / udp | messages | one message per call, arrival order unspecified, never a duplicate | one call = one message submitted with deadline D; returns when the message is queued, not when delivered; identical for stream and datagram transport | preserved |
| Lossy / udp | messages | one message per call | one call = one datagram; refused with `message_too_large` above `max_message_size` | preserved |

- `close` ends this connection only (the pooled session is untouched). For a
  byte stream it half-closes write and releases the stream; for messages it
  closes the stream/flow. Idempotent.
- `close_write` (byte streams) sends FIN without closing read.
- Write deadlines on a message connection bound the time to queue; they do not
  extend D.
- A connection reports `max_message_size` (message kinds). For lossy it is
  derived from the path (`reliability.md` section 6.1); for Deadline it is 65507, or
  `DG_MAX` when `deadline_transport` is `datagram` (`reliability.md` section 5.4.1).
  Path-derived limits can change after a path change; SDKs MUST re-check them for
  each write.
- Dropped messages (expiry, budget) are counted in the connection stats and never
  reported as write errors.
- After session loss (section 7) a Reliable connection fails with `session_lost`
  on its next read and write. A message connection (Deadline, Lossy) is
  re-bound to a replacement session transparently when the replacement succeeds
  within 30 s (not measured), during which writes are dropped (counted) and reads block; if
  it does not succeed, the connection fails with `session_lost`.

## 4. Convenience (OPTIONAL)

`forward(listen_address, open_inputs)`: listen locally and, for each accepted
TCP connection (or each distinct UDP local peer, with an idle timeout of 60 s),
`Open` one connection and copy both ways until either side ends. It MUST
stop when the caller cancels, MUST close every connection it opened, and MUST
bind IPv4 and IPv6 loopback both when given a loopback host, failing if either
port is already in use by another program.

## 5. Errors

Every failure is one of the kinds below. SDKs MUST expose the kind as a stable
machine identifier (the identifier string below) and SHOULD wrap detail for
logs. Detail MUST NOT contain credentials.

| Identifier | Retryable | Source |
|---|---|---|
| `invalid_argument` | no | local |
| `not_authenticated` | no | HTTP 401 |
| `not_authorised` | no | 403 `forbidden`, `out_of_scope` |
| `not_entitled` | no | 403 `edgewire_not_entitled` |
| `account_locked` | no | HTTP 402 |
| `device_not_found` | no | 404 `not_found`, `no_device_identity` |
| `device_unreachable` | yes | 504 `device_unreachable` |
| `device_unsupported` | no | 409 `device_unsupported` (device agent too old); `UNSUPPORTED` |
| `client_upgrade_required` | no | 409 `client_upgrade_required` (the device's key needs a grant version the client does not verify) |
| `service_not_configured` | no | 404/409 `target_not_configured`; `TARGET_DENIED` at open |
| `service_denied` | no | `TARGET_DENIED` after the session is up (for example shrink) |
| `reliability_unsupported` | no | local check; code 13 |
| `busy` | yes | 429 `device_busy`; `BUSY` |
| `limit_exceeded` | yes | 429 `too_many_sessions`, `limit_exceeded`; `LIMIT_EXCEEDED` |
| `no_path` | yes | ICE/relay failure; `NO_PATH`; carries a `relay_not_entitled` flag |
| `auth_failed` | no | `AUTH_FAILED`; grant rejected by the client |
| `revoked` | no | `REVOKED`; renewal refused for access reasons |
| `grant_expired` | yes (reopen) | `GRANT_EXPIRED` |
| `session_lost` | yes (reopen) | connection died while in use |
| `message_too_large` | no | local; `MESSAGE_TOO_LARGE` |
| `short_buffer` | no | local read |
| `closed` | no | operation on a closed connection or SDK client |
| `timeout` | yes | caller deadline |
| `unavailable` | yes | 503 `unavailable` |
| `internal` | no | anything else |

An SDK MUST offer a single predicate telling whether an error is retryable.
Retryable means "the same Open may succeed later without changing inputs".

## 6. Pooling

### 6.1 Pool key

Sessions are shared between connections only when ALL of these are equal:

`(control-plane URL, principal id, organisation, device, application, liveness, path class)`

where `principal id` is the subject returned by the token exchange (not the raw
credential, and never "the process"). Two different principals, two different
organisations or two different credentials that resolve to different subjects
MUST NOT share a session. A connection opened with a narrowed `admrl_ew_` token
uses the token's subject and additionally the token id in the key. The path class is
`cloud` for sessions opened through the control plane and `lan:<credential id>` for
LAN sessions (`lan.md` section 6.1); a LAN session's principal id is the
credential's `principal` and its liveness is not part of the key. Cloud and LAN
sessions are never shared.

### 6.2 Reuse

An `Open` for a pool key with a live, authenticated session MUST reuse it: it
opens a new stream or flow and never repeats the control-plane session request
while the grant already contains the service. Establishment is single-flight: concurrent
`Open`s for one key wait for the one in progress.

### 6.3 Limits

When the session reaches its stream limit (`limits.streams`) further `Open`s fail
with `limit_exceeded` (they do not silently open a second session). An SDK
MAY open a second pooled session for the key if the entitlement allows it,
but MUST NOT exceed 2 per key.

### 6.4 Grant upgrade

If the pooled session's current grant does not list `service`:

1. Call `POST /session/{sid}/upgrade` (`control-plane.md` section 4.5) with the
   current grant and `add_targets: [service]`.
2. Verify the returned grant is a valid successor (`grant.md` section 5).
3. Send it on the control stream as `renew`; wait for `notice renewed` with the
   returned `rev` (timeout 5 s).
4. Only then open the stream or flow.
5. Concurrent upgrades for one session are serialised; `Open`s waiting for the same
   service share one upgrade.

Failure mapping: `403 out_of_scope` -> `not_authorised`; `404` or `409
target_not_configured` and `renew_denied TARGET_DENIED` ->
`service_not_configured`; `429` -> `limit_exceeded`. The session continues after a
failed upgrade. When the device rejects an upgrade (or the successor never
arrives) the client keeps its accepted grant and renews from it: it always
presents the last grant its DEVICE accepted, never an issued one the device has
not acknowledged. The issuer mints `rev` above everything it has issued, so the
renewal is accepted even though the revision skips values.

### 6.5 Idle close

When the last connection of a session closes the SDK starts the `pool_idle`
timer; an `Open` arriving earlier cancels it. At expiry the session is closed
(QUIC close `OK`) and ended at the control plane (`DELETE`), the signalling
connection is closed and key material is zeroised where the language allows.
Client shutdown closes every session at once.

## 7. Lifecycle

- **Grant renewal**: at two thirds of the remaining life, `POST /session/{sid}/renew`
  with the current grant; deliver with `renew`; update the stored grant after
  `notice renewed`. Retry every 10 s on transport failure. A refusal because
  access was removed ends the session with `revoked`; a refusal because a
  service was removed yields a shrink (`grant.md` section 5): connections to
  removed services fail with `service_denied`; the others continue.
- **Signalling credential**: each renewal response may carry a new signalling
  credential (`control-plane.md` section 7.3); the SDK MUST use the latest one for
  every reconnect and MUST NOT use a credential captured at connect time.
- **Token refresh**: exchange a new EdgeWire token before the current one has
  fewer than 5 minutes left; use the new token for subsequent calls; a session
  does not end because its token expires (it ends when its grant expires).
- **Failover**: automatic (`paths.md` section 6). The application sees no
  event unless it asked for diagnostics; blocked reads/writes resume.
- **Session loss**: when the session ends for any reason other than `close`:
  Reliable connections fail with `session_lost` (or the specific error:
  `revoked`, `grant_expired`, `no_path`); message connections re-bind
  (section 3). New `Open`s create a new session (new `sid`, new keys).
- **Server-side end**: on `close` of the last connection plus idle expiry, on client
  shutdown and on session failure, the SDK SHOULD call `DELETE /session/{sid}`
  with a short timeout; failure to do so is harmless (the grant expires).
- **Trust roots**: production root public keys (`trust.md`) MUST be embedded in the
  SDK build with support for two roots per scope; issuer keys are learned from
  certificates verified against them (`trust.md` section 3), plus legacy issuer
  entries until their retirement; an environment override
  `ADMRL_EDGEWIRE_TRUST` (path to a trust JSON file) MAY be supported for private
  installations. An SDK with an empty trust set MUST refuse to open sessions
  (`auth_failed`). Trust MUST NOT be fetched from the control plane at run time as
  the sole root.

## 8. Diagnostics (OPTIONAL but recommended)

`path` (kind direct / relay-udp / relay-tls, local and remote candidate types,
rtt, effective liveness values from the grant), `stats` (application bytes per direction, QUIC wire bytes as diagnostics only,
streams, datagrams dropped, FEC counters, expired and retransmitted messages,
transport chosen per Deadline flow), `events` (`path-changed`, `degraded`, `recovered`, `upgraded`,
`budget_unmet`). None is required for correct operation.

## 9. Security requirements for SDKs

- Ephemeral session keys are never written to disk and never reused across
  sessions.
- The grant is verified (signatures, scope, device, organisation, client key)
  before any network use of its contents (signalling connection, ICE).
- Credentials, JWTs, key secrets and tokens MUST NOT be logged or placed in error text.
- The EdgeWire token is sent only to the configured control-plane URL.
- An SDK MUST NOT expose NATS, packet relay, rescue applications or
  scope selection.

## 10. Informative example (Go reference)

```go
package edgewire

type Reliability struct{ /* zero value = Reliable */ }
func Deadline(d time.Duration) Reliability
func Lossy(maxLoss float64, maxLatency time.Duration, opts ...LossyOption) Reliability
func WithFECCoder(coder string) LossyOption // "cauchy" default, optional "rlc"

type Options struct {
    DeviceID, OrgID, Service string
    Reliability Reliability
    DeadlineTransport DeadlineTransport // Auto (default), Stream, Datagram
    Liveness    Liveness  // Fast (default), Economy, or explicit durations
    Priority    Priority
    Credential  string // bearer or key document; default: section 2.1.1 chain
    APIURL      string // default: section 2.1.1, finally https://api.admrl.co
    PathPolicy  PathPolicy
    PoolIdle    time.Duration
    Logger      *slog.Logger
    Client      *Client // optional; default shared per (APIURL, credential)
}

func Open(ctx context.Context, o Options) (*Conn, error) // *Conn implements net.Conn
func Forward(ctx context.Context, listen string, o Options) error
func IsRetryable(err error) bool
```

Ten-line application: see `examples/http`.
