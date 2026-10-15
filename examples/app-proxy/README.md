# app-proxy (draft integration example)

This is a source-level example, not proof of live-device acceptance or a
published billing contract. The commands below require existing permissions,
entitlements and device configuration; they do not grant any of them.

A customer application using EdgeWire against Admiral. It listens on a local TCP
port and tunnels every connection to a named TCP service in the running workload
container (here container-loopback `127.0.0.1:8080`), end to end encrypted,
direct where possible. This is not a host port proxy. Admin SSH and workload
exec are separate, independently authorised applications, not forwarding targets.

Flow (`main.go`):

0. Every `/v1` call carries `X-Organization-ID` (`-org` / `ADMRL_ORG`), and
   every response is wrapped as `{"code","msg","data"}`; the client unwraps
   `data` and reports `msg` on non-2xx.
1. `POST /v1/edgewire/token` with `Authorization: Bearer $ADMRL_TOKEN`
   returns `data: {token, id, expires_at, subject: {kind, id}, scope: {organisation_id, devices, targets}}` (`subject` may also contain `display`). The request scopes
   the token to this device and target (`devices: [device], targets: [target]`),
   so a leaked EdgeWire token can't reach anything else.
2. Generates an ephemeral `identity.Keypair` and NATS nkey (never stored), then
   `POST /v1/cli/edgewire/session` with the EdgeWire token, the device ID,
   `targets: ["http"]`, the public keys and `nats_pub`. The response carries
   `data: {session_id, device_id, device_name, expires_at, signed_grant, device_ice, nats_urls, nats_jwt, inbox_prefix}`.
3. Connects to NATS with the JWT and nkey seed, then `client.Dial`.
4. For each local connection opens a session stream to the target and pipes it
   (`forward.Listen`).
5. At two thirds of the grant lifetime calls `POST .../session/{sid}/renew` and
   `session.RenewGrant`.
6. On Ctrl-C closes the session and calls `DELETE /v1/cli/edgewire/session/{sid}`.
7. Logs path changes (direct / relayed / degraded) and periodic stats.

## Device prerequisites

Use Go 1.27 and run from the library root. The organisation must be entitled
to EdgeWire and the caller must have permission to open a session on the device
(backend relation `edgewire`). Token exchange does not grant that permission.
TURN relay entitlement is separate; standard customer application sessions are
not guaranteed a messaging packet fallback if ICE fails.

The device needs identity v2, provisioned issuer trust, and an agent with
container-namespace and workload-lifecycle enforcement. Save the named service
in the workload Configuration (merge into the existing spec):

```json
{"spec":{"edgewire":{"services":[{"name":"http","protocol":"tcp","port":8080}]}}}
```

Use the existing Configuration save/version/render and fleet assignment/rollout
or pin workflow to apply it to the device. The service must listen on port 8080
on loopback **inside the running workload container**. Do not publish a host port;
`spec.ports` is not required. The retired per-device targets PUT API is not a
configuration path. Declaring a service does not start it. Missing or replaced
workloads and unsupported agents fail closed, with no host fallback. This example
does not save/apply configurations, enable entitlements or grant permissions.

## Run

Use a CLI login token or service-account bearer access token for `ADMRL_TOKEN`.
The sample always uses Bearer authentication; it does not implement personal
API tokens' two-header authentication scheme. Set the token securely in your
shell before running these commands.

```sh
export ADMRL_ORG='your-organisation-uuid'
export ADMRL_EDGEWIRE_TRUST=./trust.json
curl --fail --silent --show-error 'https://api.admrl.co/v1/edgewire/trust' \
  -H "Authorization: Bearer $ADMRL_TOKEN" \
  -H "X-Organization-ID: $ADMRL_ORG" \
  | jq -e '.data | select(type == "array" and length > 0)' > "$ADMRL_EDGEWIRE_TRUST"
```

This trust retrieval requires `curl` and `jq`. Check it succeeded before starting
the proxy; save only the `data` array, not the response envelope. Retrieve keys
from the trusted backend HTTPS endpoint, not an untrusted peer. An empty array
means the backend has no configured issuers for this integration.

In one terminal:

```sh
go run ./examples/app-proxy \
  -device 522001a8-6cb1-4e91-a113-dfb3f57b964d \
  -target http -listen 127.0.0.1:18080
```

In another terminal:

```sh
curl --fail http://127.0.0.1:18080/
```

Keep the local listener on loopback unless deliberately exposing the service;
the listener adds no authentication for local callers.

`trust.json` lists the grant issuer public keys the client accepts (the client
refuses any grant not signed by one of them, or issued for a different device or
scope than requested). It is the JSON the backend serves, an array of
`{"kid", "scope", "ed25519", "mldsa65"}` with both key halves in padded URL-safe
base64 (`identity.PublicKey.B64`); `kid` must equal `grant.KID(pub)`. Load it with
`grant.LoadTrustFile`.

Flags: `-trust` (default `$ADMRL_EDGEWIRE_TRUST`, required), `-org` (default `$ADMRL_ORG`, required), `-api` (default `https://api.admrl.co`), `-device`
(default `522001a8-6cb1-4e91-a113-dfb3f57b964d`), `-target` (default `http`),
`-listen` (default `127.0.0.1:18080`).

## Local demo and tests

```sh
go run ./examples/http
go test -race ./examples/app-proxy
go vet ./examples/...
```

The standalone HTTP demo starts both endpoints locally without an account or
remote device and prints `via direct: hello from the device`. The app-proxy tests
cover the HTTP envelope/token schema and organisation header against an
`httptest` server, plus real local TCP forwarding and grant renewal against
`server.Accept` over `signal.NewMemPair`. They do not prove live API permissions,
TURN reachability, usage ingestion or invoice generation. `go vet ./examples`
fails because the directory itself has no Go files; use the recursive pattern.

## Current limitations

The example renews grants but does not refresh its exchanged EdgeWire token or
apply a refreshed messaging JWT returned on renewal. Long-running sessions can
therefore fail when those credentials expire. Renewal failure ends the proxy;
it does not automatically re-establish a session. Signalling connectivity is
required even for direct application traffic. The sample is a TCP proxy, not an
HTTP router, TLS terminator or UDP listener.

Session stats count QUIC packet bytes, not complete network/provider bytes or
an invoice estimate. Routing usage contracts, FEC overhead boundaries and the
unverified ledger-to-invoice integration are described in
[Metering and pricing boundary](../../docs/metering.md). Full billing rates and
invoice generation have not been verified.
