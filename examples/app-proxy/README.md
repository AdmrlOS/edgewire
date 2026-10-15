# app-proxy

A customer application using EdgeWire against Admiral. It listens on a local TCP
port and tunnels every connection to a TCP service on a device (here the
device's `127.0.0.1:8080`), end to end encrypted, direct where possible.

Flow (`main.go`):

0. Every `/v1` call carries `X-Organization-ID` (`-org` / `ADMRL_ORG`), and
   every response is wrapped as `{"code","msg","data"}`; the client unwraps
   `data` and reports `msg` on non-2xx.
1. `POST /v1/edgewire/token` with `Authorization: Bearer <CLI/API/service-account token>`
   returns `data: {token, id, expires_at, subject, scope}`. The request scopes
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

The org must be entitled to EdgeWire, and the device must declare the target:

```sh
curl -X PUT "https://api.admrl.co/v1/devices/522001a8-6cb1-4e91-a113-dfb3f57b964d/edgewire/targets" \
  -H "Authorization: Bearer $ADMRL_TOKEN" -H "X-Organization-ID: $ADMRL_ORG" \
  -H "Content-Type: application/json" \
  -d '{"targets":[{"id":"http","kind":"tcp","address":"127.0.0.1:8080","allow_lan":false}]}'
```

## Run

```sh
export ADMRL_TOKEN=...
export ADMRL_ORG=<organization-id>
export ADMRL_EDGEWIRE_TRUST=./trust.json   # issuer keys, see below
go run ./examples/app-proxy -device <device-id> -listen 127.0.0.1:18080
curl http://127.0.0.1:18080/
```

`trust.json` lists the grant issuer public keys the client accepts (the client
refuses any grant not signed by one of them, or issued for a different device or
scope than requested). It is the JSON the backend serves, an array of
`{"kid", "scope", "ed25519", "mldsa65"}` with both key halves in padded URL-safe
base64 (`identity.PublicKey.B64`); `kid` must equal `grant.KID(pub)`. Load it with
`grant.LoadTrustFile`.

Flags: `-trust` (default `$ADMRL_EDGEWIRE_TRUST`, required), `-org` (default `$ADMRL_ORG`, required), `-api` (default `https://api.admrl.co`), `-device`
(default `522001a8-6cb1-4e91-a113-dfb3f57b964d`), `-target` (default `http`),
`-listen` (default `127.0.0.1:18080`).

## Test

`go test ./examples/app-proxy` covers the HTTP client against an `httptest`
server, and the proxy and renewal loop against `server.Accept` over
`signal.NewMemPair`.
