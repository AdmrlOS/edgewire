# edgewire

Go library for EdgeWire: authenticated, post-quantum, metered QUIC sessions
between a client and an Admiral edge device. Design: `../specs/edgewire.md`.
Wire format and test vectors: `spec/wire.md`, `spec/vectors.json`.
Public API summary for other repos: `API.md`.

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
