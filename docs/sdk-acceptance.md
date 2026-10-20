# Phase 3b local acceptance ledger

The root SDK is implemented in this candidate; this is **not full C2 conformance or a release approval**.
Only local httptest + issuer/device facades, embedded NATS, and loopback services
were exercised. No device or production backend traffic.

## Implemented and locally exercised

- Root Open / NewClient / Client.Open, Close; net.Conn byte and message adapters.
- HTTP envelope, org/auth headers, no spec negotiation, and typed HTTP errors; redirects refused.
- Device-scoped in-memory token exchange/cache; exactly one refresh/retry on 401
  (implementation present, dedicated rejection/cache tests still needed).
- Ephemeral hybrid identity + signalling nkey; grant verification before signalling.
- Principal/org/device/application/liveness pool key, single-flight establishment,
  compatible local overrides, service upgrades and idle DELETE.
- Accepted-grant retention after device-rejected upgrade, renewal skipping the
  rejected revision; short TTL renewal updates shared JWT holder.
- NATS reconnect after ForceReconnect, automatic resubscription, network-change
  hook and degraded-path ForceReconnect.
- Reliable TCP, Reliable UDP, Deadline auto, Lossy unprotected UDP echo.
- Reliable session-loss error and Deadline replacement session with dropped writes.
- Message short-buffer consumption, read deadline changed during pending read.
- Dual-stack loopback TCP Forward, occupied-port rejection and cancellation.
- Root layering excludes both rescue packages and device/issuer implementation.
- Small examples/forward app, README and API.md contract/trust instructions.

## Candidate follow-up (partial; not full acceptance)

- `8f04dc6`: zero PoolIdle now means 30s default; negative means immediate.
  CustomLiveness adds validated signed-bound requests and pool isolation. Unit
  validation is covered; custom HTTP issuance/clamping still needs a root test.
- `1ae06ff`: session terminal code/reason survives Done and reliable Conn errors;
  revoked root regression and engine remote-close regression pass under race.
- `feaf396`: udp:// local Forward maps each peer to a message connection with
  bounded inbox and 60s inactivity cleanup. Two-peer Deadline loopback and
  cancellation pass five race repetitions. Dedicated idle/overload tests remain.
- `0e27b21`: authenticated operator/account embedded NATS disconnects on actual
  user JWT expiry, reconnects after renewal, rejects the original expired JWT,
  and retains application echo. No ForceReconnect is used by this test.
- `9d5e1d7`: additive ClientOptions.NetChange hook exercised from the root;
  signalling reconnect and post-restart echo pass five race repetitions. This
  does not yet kill the old socket/IP, so destructive root path loss remains open.
- `5e0d2a6`: AppTx/AppRx count application I/O per stable Conn, including
  replacement forwarding. Transport/FEC counters remain shared session counters.
- `a9221ed`: the stall flake reproduced twice in 300 race executions with exact
  outcome partition expired=31, packetized=1, discarded=0. The stall flag raced
  an already-positive CanSend iteration. Synctest quiesces the sender before
  admission; all 32-expired and zero-late assertions are unchanged. Fixed stress
  `-race -count=100 -cpu=1,4,12` passes all 300 executions.

## Remaining concrete gaps

- Embedded trust is intentionally empty. An authenticated public-root release
  artifact is mandatory; override/injection works for private installs/tests.
- Custom liveness HTTP issuance/clamping integration still needs a dedicated test.
- UDP Forward 60s idle expiry and overload need deterministic dedicated tests.
- Conn transport/FEC Stats remain session-level; AppTx/AppRx are isolated, but
  terminal transport counters across retired sessions are not accumulated.
- Root SDK network-change restart is exercised; destructive socket/IP loss is
  not yet independently tested. Engine failover is a separate regression gate,
  not root-level destructive path recovery proof.
- Deadline forced stream/datagram, protected Lossy, Lossy rebind, multi-connection
  replacement sharing, credential/principal/org isolation, token-cache/401
  behavior, shrink-specific service_denied/revoked mapping, cancellation while
  creating sessions, reconnect exhaustion and deadline-blocked flow writes need
  dedicated root SDK tests/hardening.
- Exchanged token subjects key pools correctly. Opaque caller-supplied narrowed
  tokens are conservatively isolated by a SHA-256 token fingerprint because the
  control-plane contract exposes no introspection endpoint for their subject/id.
- Flow write deadlines currently pre-check queue entry but cannot cancel a blocked
  internal flow.Send; the engine needs context-aware admission to meet net.Conn.
- Terminal close code/reason propagates for reliable state/I/O failures; message
  recovery-policy and concurrent-close coverage remain incomplete.
- Best-effort end requires a verified grant/SID. Invalid open responses without a
  verifiable SID cannot safely be ended.

## Platform diagnostics/resilience follow-up

All public changes are additive to the cb1ad57-era facades; no consumer pins or
consumer source trees were changed. Consumers must wire their adapters:

- Device state: read `Server.Sessions()[i].Diagnostics` for selected path/pair,
  RTT, start/path-change times, streams/flows, application and per-path wire
  bytes, FEC/drop counters, signed bounds/current silence threshold, and recovery.
  Fixed-cardinality labels only; endpoints/SIDs stay in restricted state, not
  Prometheus labels. Snapshot counters are not agent-lifetime aggregates.
- Device signalling: `device.NATS` automatically ForceReconnects on T1 and
  observes CONNECTED without replacing the owner's handlers; NATS restores
  subscriptions and the facade resends current restart/candidates. Custom
  transports use OnNetChange and `Server.Reconnected()`. Reconnect-enabled NATS
  with current authentication remains an agent prerequisite.
- Rescue: pass `Options{DirectOnly: true}` for --direct; this forbids TURN and
  NATS including later generations. Set `Options.OnNATSJWT` to update the dynamic
  NATS JWT holder; call `Session.RenewWithJWT(ctx, sg, responseJWT)` rather than
  discarding the response credential. The rescue facade owns renewal and reconnect credential updates.
- Embedded NATS + destructive device-side vnet address change preserves the
  existing stream and close subscription; the test observes both an explicit
  disconnect and independent T1 reconnect. Diagnostics are asserted after the
  facade's real TCP/UDP/upgrade/renew/shrink round trip. Rescue direct/no-fallback
  paths are real QUIC tests; accepted/rejected/empty JWT callback behavior is
  tested at the renewal boundary. No authenticated rescue JWT-expiry test was
  added; root authenticated expiry coverage above remains separate.

FEC default integration now uses a virtual clock with unchanged assertions,
retaining strict real-socket mode (`EW_FEC_WALL=1`) and source-stage attribution.
See [fec-clock-attribution.md](fec-clock-attribution.md). Actual previous transport
was loopback UDP, not vnet. Induced CPU starvation fails before/inside QUIC
admission; the exact historical 288/400 natural-load failure was not reproduced,
so its precise cause remains unproven. No production FEC/controller bounds were
weakened and no claim of full loss/latency conformance is made.

Local regression evidence (scratch prefix `/Users/danielward/.hermes/cache/scratch/`):

- `ew-platform-full-1/2`: two sequential uncached `go test -race -count=1 ./...`,
  both exit 0, no FAIL/race markers; source frozen at `123254b`. After the final
  three combined FEC runs, `ew-platform-frozen-full-1/2` repeated the sequential
  uncached full suites on that same source: 0/0, followed by both vet commands
  returning 0. Only documentation changed afterwards.
- `ew-platform-vet`, `ew-platform-examples-vet`: `go vet ./...` and
  `go vet ./examples/...`, both exit 0. Changed Go files are gofmt-clean and
  `git diff --check` passes.
- `fec-fixed-1/2/3`: three combined `-run TestFEC -count=50 -race`, all exit 0;
  50 integration executions independently counted in each log. Final frozen
  `fec-frozen-1/2/3` repeats all exit 0 too (50 integration executions and 50
  source-stage attribution records per log, zero FAIL/race markers). Separate stress
  `-count=10 -cpu=1,4,12 -race` exits 0 (30 executions).
- `ew-platform-failover`: a/b/s Fast, five repetitions per zero/real latency,
  exactly 30 parsed JSONL results, 30 recovered, zero died, exit 0. Stream median
  ms (zero/real): a 327.3/417.2, b 327.3/346.1, s 1828.1/2234.6.
- `fec-wall-attribution-final`: deliberately overloaded strict mode exits 1,
  retained as failure evidence (400 submit, 302 admit, 228 packetize, 74 expired,
  182 arrival/receive). It is not a passing production-load gate.

No live device validation, deployments, consumer updates or release tags.

## Regression evidence

Historical source `5e0d2a6` (superseded by the platform follow-up above):
- Two sequential uncached full race suites `ew-sdk-frozen-1/2` exit 0/0.
- `go vet ./...`, `go vet ./examples/...`, gofmt and diff-check pass.
- Fresh failover a/b/s Fast, five runs per zero/real latency: exactly 30 JSONL
  rows, all recovered, none died (`ew-sdk-failover-fresh-5e0d2a6.jsonl`).
- `ew-sdk-fec50` (all TestFEC, count=50, race) FAILED once: received 288/400,
  path dropped 111 in TestFECOverLossyPath. No assertion was changed. This is an
  historical acceptance failure, not erased by those clean full suites. The
  unchanged focused `TestFECOverLossyPath -race -count=50` rerun subsequently
  exits 0 (`ew-sdk-fec-isolated`); it does not establish the full FEC gate clean.
- `ew-sdk-final-2` was an earlier build failure caused by a temporary unused
  import during test-harness editing; the frozen runs above started after edits.

Historical pre-follow-up evidence:

- Final unchanged code: two sequential `go test -race -count=1 ./...` returned 0
  (`ew-sdk-confirm-1/2.log` and `.exit`), with no FAIL or race markers.
- `go vet ./...`, `go vet ./examples/...`, and `git diff --check` returned 0.
- `go test -race ./internal/session -run TestFEC -count=50` returned 0.
- Failover a/b/s, fast, five repetitions per 0/real latency: exit 0;
  parsed JSONL has exactly 30 results, 30 recovered, zero died. Stream median
  milliseconds: a 328.4/408.0, b 327.9/344.2, s 1825.8/2264.9 (0/real).
- Historical pre-fix evidence (superseded by a9221ed): an earlier final-suite attempt was 0 then 1: existing
  TestTransportExpiresAfterControllerStall saw expired=31, want 32. No assertion
  was weakened. The following unchanged-code sequential pair passed; dedicated
  count=50, cpu=1,4,12 stress evidence is retained separately. This intermittent
  engine gate is not erased by later success. Dedicated stress returned 1 with
  two expired=31 failures across count=50 and cpu=1,4,12 (150 executions). The
  intermittent transport-test synchronization/root cause remains unresolved;
  do not treat the two clean full runs as proof this flake is fixed.

Logs and exit files are in the task scratch directory under `ew-sdk-*`.
