# edgewire

Go library for EdgeWire: authenticated, post-quantum, metered QUIC sessions
between a client and an Admiral edge device. Design: `../specs/edgewire.md`.
Wire format and test vectors: `spec/wire.md`, `spec/vectors.json`.
Public API summary for other repos: `API.md`.
Draft integration contract: [metering and pricing boundary](docs/metering.md).
Per-path telemetry is not proof of completed routing-aware billing.

## Application proxy examples

- `go run ./examples/http` starts both endpoints locally; it needs no account
  and returns `via direct: hello from the device`.
- [app-proxy](examples/app-proxy/README.md) exchanges a bearer credential for a
  scoped EdgeWire token and forwards client-local `127.0.0.1:18080` to named
  workload service `http` (TCP port 8080 on loopback **inside the container**).
  Save `spec.edgewire.services: [{"name":"http","protocol":"tcp","port":8080}]`
  in the workload Configuration and apply it through the normal version/render/
  fleet rollout workflow; no host-published port or per-device target API is used.
  It requires issuer trust, organisation context,
  device permission, entitlement and a running target service. Its README has
  the API flow and limitations; local tests are not live-device acceptance.

```sh
go test -race ./examples/app-proxy
go vet ./examples/...
```

```
grant/     CBOR grant, hybrid Ed25519 + ML-DSA-65 signing, trust store, bounds
identity/  hybrid keypair, key files, channel-bound Auth message
signal/    Signaler interface, NATS implementation, in-memory pair
path/      ICE / NATS / switch / meter / rate PacketConns
session/   QUIC + TLS 1.3 hybrid ML-KEM, control stream, streams, flows
client/    Dial          server/   Accept
forward/   target dialers and client listeners   meter/  usage records
backend/   grant minting, TURN credentials, NATS session role shape
cmd/ewproxy   reference client (forward, stdio)   examples/   runnable demos
```

Needs Go 1.27 (stdlib `crypto/mldsa`, `tls.SecP384r1MLKEM1024`). Only new
third-party dependency: `github.com/quic-go/quic-go`.

```
go test -race ./...
go run ./examples/http
```

Not done yet: netns + NAT harness (`test/`), netem profiles, hardware benchmarks.
