# Signed application binding (grant v2)

One EdgeWire protocol carries separate applications. Application identity is an
issuer-signed authority boundary, not a routing hint. This source change is not
a release: no tag, publication, deployment, or consumer dependency update.

## Exact consumer API

`grant.Grant.Application string` uses CBOR/JSON key `application`.
`backend.MintParams.Application string` is required; `backend.MintGrant` emits
`V: grant.VersionApplication` (2), with no v1 mint mode. `Issuer.Sign` also
rejects v1. Callers must choose the application from their authenticated,
authorized endpoint, never from an unsigned SID, requested target or request hint.

| Application constant/value | Scope | SID prefix | Targets |
|---|---|---|---|
| `ApplicationWorkloadForward` / `workload-forward` | standard | ew | 1–32 named services; excludes ssh, exec, debug |
| `ApplicationAdminSSH` / `admin-ssh` | rescue | ssh | exactly `["ssh"]` |
| `ApplicationWorkloadExec` / `workload-exec` | rescue | wx | exactly `["exec"]` |
| `ApplicationAdminDebug` / `admin-debug` | rescue | wd | exactly `["debug"]` |

All constants are in `grant`. Unknown/empty/case-variant applications, mixed
reserved targets, inconsistent scopes/prefixes and duplicate targets are rejected
by signing, decoding and verification. Standard and rescue issuer trust remain
separate. Service names alone do not authorize a configured service: the device
must check its active configuration and lifecycle lease.

`client.Options.Application` and `server.Options.Application` optionally pin a
handler's expected application; application-specific consumers should set them.
The generic transport does not choose or implement an application handler.
Dispatch only after signature verification, and never let customer grants enter
privileged SSH/debug handlers.

## Minimal migration without disabling existing rescue

The old live v0.1.1 library accepts only grant v1. Its deployed binaries and
backend remain untouched by this change. Old verifiers reject v2, even though
unknown CBOR keys are otherwise ignored. The signature prefix remains exactly
`edgewire-grant-v1`; the signed `v` distinguishes payload schemas. QUIC ALPN,
Auth and signalling versions do not change.

1. Upgrade device/client verifiers before switching the backend mint. For each
   approved existing rescue handler, select a policy from trusted code:

   ```go
   policy := grant.CompatibilityPolicy{
       LegacyRescueApplication: grant.ApplicationAdminSSH,
   }
   g, err := trust.VerifyWithPolicy(signed, policy)
   // server.Options{Application: grant.ApplicationAdminSSH, Compatibility: policy}
   // client.Options has the same fields.
   ```

   Use `ApplicationWorkloadExec` or `ApplicationAdminDebug` for the respective
   approved handlers. Do not select policy from an unsigned open request.
2. `Verify` and `SignedGrant.Decode` reject v1 by default. Explicit
   `VerifyWithPolicy` / `DecodeWithPolicy` permit only v1 with **no application
   key**, rescue scope, correct rescue issuer, and the exact selected prefix and
   single target. `DecodeWithPolicy` does not check signatures/time; never use it
   for device authorization. Policy cannot enable customer v1, standard grants,
   unknown applications, or arbitrary rescue target lists. The returned v1
   payload retains `Application == ""`; do not mutate or re-sign it as inferred
   authority. `g.CheckApplication(expected, policy)` is for already verified data.
3. Update every mint caller to supply Application plus the table's scope, SID
   prefix and targets. Scope defaults to standard and prefix to ew only; rescue
   callers must explicitly set their matching values. Build all consumers before
   creating any release tag or switching backend mint. Customer forwarding v1 is
   intentionally not carried across this boundary; keep it disabled during the
   transition. Preserve approved rescue gates independently.
4. Renewals preserve V, Application, and all fields except NBF/EXP. v1-to-v2
   conversion requires a new session. Compatibility is threaded into
   `session.Config.Compatibility` for client renewal decoding and server renewal
   verification. Low-level session consumers must supply their verification
   callback and matching policy themselves.
5. Remove legacy opt-ins after old rescue grants/sessions are drained. Do not
   add an unbounded global allow-v1 flag.

## Workload lifecycle and isolation are separate

Canonical configuration is `spec.edgewire.services`, mirrored by core
`container.Configuration.EdgeWire` at CBOR integer key 19. This is a configured
service declaration, **not** a workload runtime generation identifier. No signed
PID, invented configuration revision, or fictitious generation is added here.
The backend cannot know the actual runtime generation. A future signed config
reference needs an actual stable/versioned shared contract before implementation.

The device must pin a runtime workload lease at accept, resolve only configured
container services, revoke before stop/replacement, and never automatically
rebind an existing session to a replacement. Host-network containers must be
denied; namespace entry alone does not block bridge/gateway/host access. No host
fallback is authorized by application binding. Until a strict isolated dialer
and lifecycle lease are implemented, customer forwarding must fail closed as
UNSUPPORTED. Existing generic forward helpers and account-free demos are not
production container isolation or authorization.

`go test ./...`, `go test -race ./...`, `go vet ./...`, and
`go vet ./examples/...` are local library gates; they do not prove a live-device
rollout or downstream consumer compatibility.
