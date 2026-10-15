# EdgeWire Go API (module `github.com/AdmrlOS/edgewire`)

Summary for code in other repos (admiral, admiral-init, admrl-cli). Authoritative
detail is in the godoc. Wire details: `spec/wire.md`. Requires Go 1.27.

Typical flows:

- Backend: `backend.MintGrant` -> send `SignedGrant` to device (`cmd.<dev>.ew.open`)
  -> device replies with `signal.ICEInfo` -> `backend.NewSessionResponse`.
- Device: build `grant.TrustStore`, `identity.Keypair`, `forward.Targets`; on open call
  `server.Accept` in a goroutine; its `Answer` callback yields the reply for the backend.
- Client: `identity.Generate`, request a session, `signal.NewNATS(nc, SideClient, dev, sid)`,
  `client.Dial`, then `OpenStream` / `OpenFlow` or `forward.Listen`.

## Signed application contract (grant v2)

See [application binding and safe rescue migration](docs/application-binding.md)
for the exact application/scope/SID/target table and staged consumer upgrade.
New mint and Sign require v2 and explicit Application. Default Decode/Verify
reject v1; legacy rescue alone needs per-handler CompatibilityPolicy.

## grant

- `type Grant struct{V int; SID, Org, Dev, Principal, Scope, Application string; ClientPub, DevicePub identity.PublicKey; Targets []string; Paths Paths; ICEServers []ICEServer; Preset string; Overrides TransportParams; Limits Limits; NBF, EXP int64}` (Application CBOR/JSON key `application`, mandatory in v2)
- `CompatibilityPolicy{LegacyRescueApplication string}` (zero = reject v1); `SignedGrant.DecodeWithPolicy(CompatibilityPolicy)`; `TrustStore.VerifyWithPolicy(SignedGrant, CompatibilityPolicy)`; `Grant.CheckApplication(expected string, policy CompatibilityPolicy) error` (verified data only). Constants `VersionApplication=2`, `ApplicationWorkloadForward`, `ApplicationAdminSSH`, `ApplicationWorkloadExec`, `ApplicationAdminDebug`.
- `type SignedGrant struct{KID string; Grant, SigEd, SigMLDSA []byte}` (CBOR and JSON tags); `(SignedGrant) Decode() (*Grant, error)` validates structure and bounds, not signatures or time
- `type Paths{Relay, NATS bool}`, `Limits{Mbps, Streams int}`, `ICEServer{URLs []string; Username, Credential string}`, `TransportParams` (ms/bytes overrides, zero = preset)
- `type Issuer{KID string; Key *identity.Keypair}`; `NewIssuer(*identity.Keypair) *Issuer`; `(*Issuer) Sign(*Grant) (SignedGrant, error)`; `KID(identity.PublicKey) string`
- `type TrustStore`; `NewTrustStore()`; `Add(kid, scope string, pub identity.PublicKey) error`; `Remove(kid)`; `Verify(SignedGrant) (*Grant, error)` (`server.Accept` never modifies the store, so one store is safe across sessions; set `Now` on it at construction) (both signatures, scope, bounds, nbf/exp with 30 s skew; field `Now func() time.Time`)
- `type TrustEntry{KID, Scope, Ed25519, MLDSA65 string}`; `NewTrustEntry(scope, pub)`; `ParseTrustJSON([]byte) (*TrustStore, error)` and `LoadTrustFile(path)` read the trust-file format the backend serves: JSON `[{kid, scope, ed25519, mldsa65}]`, key halves in padded base64url (`identity.ParseB64`), `kid` must equal `KID(pub)`, empty list is an error
- `Resolve(preset string, o TransportParams, lim Limits, scope string) (Params, error)`; `(*Grant) Params()`; `type Params` (resolved QUIC settings)
- `CheckRenewal(old, nu *Grant) error`; `ValidSID(string) bool`; `NewSID(prefix) (string, error)` (prefixes `ew`, `ssh`, `wx`, `wd`; regex `^(ew|ssh|wx|wd)_[0-9a-f]{20}$`); `Marshal`/`Unmarshal` (deterministic CBOR, dup keys rejected)
- Consts: `Domain`, `ScopeStandard|ScopeRescue`, `PresetDefault|LowLatency|Bulk|Rescue`, `MaxLifetime`, `MaxSkew`, `MaxStreams`; errors `ErrInvalid`, `ErrExpired`, `ErrUnknown`

## identity

- `type PublicKey{Ed25519, MLDSA65 []byte}` (`Equal`, `Validate`, `B64() (ed25519, mldsa65 string)`; `ParseB64(ed25519, mldsa65 string) (PublicKey, error)` use padded `base64.URLEncoding`, as the Admiral device-auth API does); `type Signature{Ed25519, MLDSA65 []byte}` (CBOR and JSON tags: `ed25519`/`mldsa65` for keys, `sig_ed25519`/`sig_mldsa65` for signatures)
- `VerifyEd25519(pub, msg, sig []byte) bool`; `type Keypair`: `Generate()`, `FromSeeds(ed, ml)`, `Unmarshal([]byte)`, `Load(dir, name)`, `LoadOrCreate(dir, name)`; methods `Public()`, `Sign(msg)`, `SignEd25519(msg) []byte` (classical half only, for endpoints that take no hybrid signature), `Marshal()`, `Save(dir, name)` (0600; atomic and durable: fsync of the file and then the directory; the directory is created 0700 and tightened to 0700 if wider), `Load` refuses group/other-readable files, symlinks and non-regular files (checks run on the opened descriptor, `O_NOFOLLOW`)
- `Verify(pub, msg, sig) error` (both must verify)
- Auth: `type Role` (`RoleClient`, `RoleDevice`), `type Auth{Role; Signature}`, `type AuthInput{Role, SID, Grant, LocalSPKI, PeerSPKI, Exporter}`, `(AuthInput) Bytes()`, `BuildAuth(*Keypair, AuthInput)`, `VerifyAuth(Auth, want Role, pub PublicKey, in AuthInput)`

## signal

- `type Signaler interface{Send(ctx, Frame) error; Recv(ctx) (Frame, error); Close() error}`
- `type Frame{T string; G uint32; Cand, Ufrag, Pwd string; Pkt []byte}`; types `TCand|TRestart|TPkt|TEOF`
- `type ICEInfo{Ufrag, Pwd string; Candidates []string}` (CBOR + JSON): the device's ICE credentials
- `type OpenReply{OK bool; Code uint32; Reason string; ICE ICEInfo}` (CBOR + JSON `ok/code/reason/ice`): the single definition of the device's reply to `cmd.<dev>.ew.open` (request body = CBOR `SignedGrant`). `Code` is a `session.ErrorCode` value (uint32 because signal cannot import session)
- `NewNATS(nc *nats.Conn, side Side, dev, sid string) (*NATS, error)`; `SideClient|SideDevice`; `Subjects(side, dev, sid)`
- `NewMemPair() (client, device Signaler)`; `ErrClosed`

## path

- `type PathConn interface{net.PacketConn; Path() Info; Events() <-chan Event}`; `Kind` (`Direct|RelayUDP|RelayTLS|NATS`), `Info{Kind; LocalType, RemoteType; Local, Remote (selected ICE pair "ip:port", empty for NATS); RTT}`, `Event{Type; Info; Reason}`
- `NewICE(ICEConfig) (*ICEPath, error)`; `ICEConfig{Servers; AllowRelay; Controlling; InterfaceFilter; IncludeLoopback; OnPkt; AutoRestart; OnFailed; AllowPrivatePeers; RemoteAddrFilter; DisconnectedTimeout; FailedTimeout; Logger}` (`RemoteAddrFilter func(net.IP) bool`, if set, must also accept a remote candidate address, on top of the built-in policy below; nil = built-in only; `OnFailed(reason)` owns recovery when ICE fails after connecting or the agent dies; timeouts are test overrides). Signalling is untrusted: a peer restart must be the next generation (cur+1) and at most one per `RemoteRestartInterval` (5 s); at most 32 remote candidates per generation; candidate lines are capped at 512 bytes and ufrag/pwd at 256; candidates must be literal IPs that are not loopback (unless `IncludeLoopback`), link-local (incl. 169.254.0.0/16), multicast or unspecified, and RFC 1918/ULA/CGNAT addresses are accepted only if `AllowPrivatePeers` is set or we gathered a private host candidate ourselves. A pair whose remote is a prflx/srflx candidate from a TURN server address named in the grant is classed `RelayUDP`, not `Direct`. `(*ICEPath).Connected()` reports the live agent state. Interfaces are re-read on every gather, so an ICE restart picks up a changed local IP; methods `Local()`, `WaitGathered`, `Start(ctx, Signaler, remote *signal.ICEInfo)`, `Wait(ctx, timeout)`, `Restart()`, `StopICE()`, `Close()`, `Agent()`
- `NewNATS(Signaler) *NATSConn` (feed inbound frames with `Deliver(pkt)`), `NewSwitch(PathConn) *SwitchConn` (`Swap`, `Notify(Event)`), `NewMeter(PathConn) *MeterConn` (`Bytes`, `Snapshot`), `NewRate(PathConn, mbps) PathConn` (token bucket on egress, which blocks, and on ingress, which drops packets beyond the budget; `(*RateConn).IngressDropped()`)
- `DefaultInterfaceFilter`, `VirtualRemote()`, timeouts `DisconnectedTimeout|FailedTimeout|KeepaliveInterval|GatherWait`

## session

- `type Session interface{OpenStream(ctx, target, ...StreamOption); AcceptStream; OpenFlow(ctx, target, ...FlowOption); AcceptFlow; RenewGrant; Ping; Grant; Path; Stats; Events; TLS; Close(code, reason); Revoke(reason); Done}` (RFC section 15 plus the extras listed)
- `type Flow interface{ID() uint64; Send([]byte) error; Recv(ctx) ([]byte, error); Close() error}`; `FlowRequest{Target}` with `Accept()`/`Reject(code)`
- Streams are `*Stream` (net.Conn + `CloseWrite`, `Ack`, `Reject`); accepted streams ack on first I/O; `Reject(conn, code)`
- `ErrorCode` `OK, GrantInvalid, GrantExpired, Revoked, TargetDenied, TargetUnreachable, LimitExceeded, NoPath, AuthFailed, Internal` (0..9), plus device-local `Busy=10, Disabled=11, Unsupported=12` (used in `signal.OpenReply.Code`); `*Error{Code, Reason}`
- `Event{Type; Path; Code; Reason}` types `EventPathChanged|Degraded|GrantRenewed|Expiring|Revoked|Closed`; `Stats`
- Priority: `Priority` `Low|Normal|High|Critical` (weights 1/4/16/64, default Normal), `WithPriority(p)` (a `StreamOption` and a `FlowOption`). quic-go has no priority API, so each endpoint schedules its own sends: writers on a connection (streams, flows, control stream = always Critical) share 64 KiB rounds by weight, the peer is told the priority in `StreamOpen`/`FlowOpen` and applies it to its replies, clamped to High (Critical is reserved for the control stream). A lone writer takes a lock-free path (about 6 ns per Write). Over loopback with a 40 Mbit/s cap, High:Normal, Normal:Low and Critical:High streams measured 4.00 byte ratio. A flow datagram that gets no budget within 25 ms is dropped (`Stats.DatagramsDropped`). `(*Stream).Priority()`
- FEC: `WithFEC(FECParams{Group: 2..16, Coder, Window})` on `OpenFlow`. One XOR parity datagram per `Group` data datagrams repairs one loss per group; delivery is in order with a reorder window (default 20 ms). Falls back to the plain format if the device does not agree. `type Coder` (`Parity`, `Encode`, `Reconstruct`) and `RegisterCoder(name, CoderFactory)` are the seam for a Reed-Solomon coder; `ErrUnrecoverable`. The datagram payload limit shrinks by 6 bytes on FEC flows
- Stats additions: `PriorityBytes map[Priority]uint64`, `SchedContended`, `DatagramsDropped`, `FECFlows`, `FECRecovered`, `FECLost` (receive side), `FECParitySent`
- `Listen` keeps the QUIC listener open until a connection passes Auth (at most 8 in flight, bounded by `HandshakeTimeout`); a failed Auth drops only that connection. Close and renewal-denied text sent to the peer is a fixed string per code. `Revoke` bounds its notice to 1 s and never waits on a stalled control writer. Inbound control messages beyond 100/s are dropped. `Config.Curves` may contain only hybrid ML-KEM groups. Flow ids must be < 2^62 and unique while pending.
- Low level: `Dial(ctx, Config)` / `Listen(ctx, Config)` over an existing `PathConn`; `Config{Key, Signed, Grant, Path, Meter, Allow, VerifyRenew, Curves, HandshakeTimeout, Now, Logger, OnClose}`; protocol types `Msg`, `StreamOpen`, `StreamResult`, `WriteFrame`/`ReadFrame`, `AppendVarint`/`ReadVarint`
- TLS: `ALPNStandard|ALPNRescue`, `ALPNFor(scope)`, `DefaultClientCurves` (SecP384r1MLKEM1024), `DefaultServerCurves` (adds X25519MLKEM768)

## client

`Options.Application string` pins the expected signed application;
`Options.Compatibility grant.CompatibilityPolicy` opts this caller into exactly
one legacy rescue application (zero rejects v1). Both apply before ICE.

- `Dial(ctx, grant.SignedGrant, DeviceICE, signal.Signaler, Options) (session.Session, error)`; takes ownership of the signaler; the grant is verified against `Options.Trust` and, when set, `Options.Device` must equal `grant.dev` and `Options.Scope` equal `grant.scope`
- `Options{Key (required); Trust (required: Dial returns an error without it); Device; Scope; Interfaces; IncludeLoopback; ICETimeout; ForceNATS; OnICE; Curves; Logger; Now}`; `DeviceICE = signal.ICEInfo`; `*ErrNoPath{RelayNotEntitled}`. `ForceNATS` skips ICE and uses the NATS packet path (requires `grant.paths.nats`, else `*ErrNoPath`); used by the CLI `--relay` mode. When the grant has `paths.nats`, an ICE failure (or a dead agent) mid-session moves the live QUIC connection to the NATS packet path and emits a `Degraded` event; the device follows on the first `pkt` frame. `OnICE(*path.ICEPath)` exposes the ICE path for diagnostics and tests (read candidates, `Restart()`, kill the agent)

## server

`Options.Application string` pins this handler's expected signed application;
`Options.Compatibility grant.CompatibilityPolicy` opts this handler into exactly
one legacy rescue application (zero rejects v1), including renewal verification.
Low-level `session.Config.Compatibility` carries the same policy for renewal
decoding. Application binding is not a container dialer or lifecycle lease.

- `Accept(ctx, grant.SignedGrant, signal.Signaler, forward.Targets, Options) (session.Session, error)`; blocks until the client authenticates; takes ownership of the signaler
- `Options{Trust, Key, Answer func(signal.ICEInfo) error (required); Interfaces; IncludeLoopback; RemoteAddrFilter (passed to `ICEConfig`); OnICE; AcceptTimeout; Curves; Logger; Now; Usage func(meter.UsageRecord); UsageInterval; MaxStdio; PktIgnored *atomic.Uint64}`; usage records are signed with `Key`. A `pkt` frame (forced switch to the NATS path) is honoured only when the local ICE agent is not Connected (or the switch already happened); otherwise it is dropped and counted in `PktIgnored`
- `CodeFor(err) session.ErrorCode`. With `Targets == nil` the caller serves `AcceptStream`/`AcceptFlow` (only grant targets are authorised)

## forward

- `Target{ID; Kind (KindTCP|KindUDP|KindUnix|KindStdio); Address; AllowLAN; Cmd func(ctx) *exec.Cmd}`; `Targets map[string]Target` (`Validate`, `Allow`)
- Device: `Serve(ctx, session.Session, Targets)` / `ServeWith(..., ServeOptions{MaxStdio})` (stdio targets run in their own process group that is killed with the session, `WaitDelay` 2 s, at most `DefaultMaxStdio`=8 concurrent per session, more get `Busy`), `ServeStream`, `PipeFlow`, `Pipe`
- Client: `Listen(ctx, s, addr, target) (net.Listener, error)` (tcp or unix), `ListenUDP(ctx, s, addr, target, idle)`, `Stdio(ctx, s, target, in, out)`

## meter

The device counts QUIC packet bytes at the metered PacketConn boundary, not
complete network/provider bytes. Records are device-view `tx`/`rx` deltas by
path kind; `Seq` starts at zero and `Stop` emits a final record even if empty.
Signing and verification are separate: the configured ingestion pipeline does
not call `meter.Verify`. See [metering and pricing boundary](docs/metering.md)
for rate/FEC overhead boundaries, replay, organisation attribution and billing
gaps. These APIs do not implement a tariff or invoice integration.

- `UsageRecord{SID, Org, Dev, Seq, WindowStart, WindowEnd, Bytes []Count, Final, Sig *identity.Signature}` (CBOR and JSON, same key names; JSON is the NATS usage wire format; `sig` is `omitempty`), `MsgID()`, `SigningBytes()` = `"edgewire-usage-v1"` (`meter.Domain`) || deterministic CBOR of the record without `sig`; `Sign(*identity.Keypair, *UsageRecord)`; `Verify(identity.PublicKey, UsageRecord) error` (both signatures; unsigned fails); `Count{Kind, Dir string; N uint64}`
- `Start(Config{SID, Org, Dev, Interval, Source, Emit, Key, Now}) *Emitter`; `(*Emitter) Stop()` emits the final record

## backend

- `MintGrant(*grant.Issuer, MintParams) (grant.SignedGrant, *grant.Grant, error)`; `MintParams{Application (required), SIDPrefix, Org, Dev, Principal, Scope, ClientPub, DevicePub, Targets, Relay, Internal, NATS, STUNURLs, TURNURLs, TURNSecret, Preset, Overrides, Limits, TTL, TURNTTL, Now}`; emits only v2. `TURNTTL` (default `DefaultTURNTTL` = 24 h, floor TTL+`TURNExtra`) is the TURN credential lifetime from mint time. It exceeds the grant TTL because `CheckRenewal` forbids changing `ice_servers`, so the credential must outlive every renewal; grant and revocation bound the session, the credential only bounds relay allocation
- `TURNCredentials(secret, sid, exp) (username, credential)`
- `RoleEdgeWireSession`, `SessionPerms(dev, sid) (SessionPermissions, error)`, `InboxPrefix(sid)`, `JWTMinter` interface (`CanMint`, `MintSession`), `NewSessionResponse(...) (SessionResponse, error)` (`ErrCannotMint` -> HTTP 503), `SessionResponse` JSON body of `POST /cli/edgewire/session`

## cmd/ewproxy

`ewproxy forward -session s.json -key-dir D -trust trust.json [-device ID] [-scope standard|rescue] [-nkey-seed F] [-nats URL] <listen> <target>` and
`ewproxy stdio ... <target>`. `s.json` is a `backend.SessionResponse`; the client key is
`identity.Save(D, "client.key")`. `trust.json` is the issuer trust file (`grant.LoadTrustFile` format); `examples/app-proxy` takes it from `-trust` / `ADMRL_EDGEWIRE_TRUST`.

## Tests

`go test -race ./...` covers priority ratios, FEC (unit and over a lossy UDP path), the mid-session
NATS fallback from either side and ICE restarts with changed local candidates. `test/netns` (Linux,
root, `ip` and `iptables`; skipped otherwise) runs a session through a masquerading NAT and an actual
client address change; see `test/netns/README.md`.
