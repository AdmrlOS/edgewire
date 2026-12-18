# EdgeWire LAN sessions (ALPN `edgewire-lan`, LAN credential v1 and v2, device certificate v1 and v2)

Normative. Additive: no byte of the customer grant (`grant.md`), the `edgewire` ALPN,
`ew.open`, the auth transcript of `wire.md` 6.3 or the v2 usage record changes.

Depends on the issuer chain (`trust.md`): embedded per-scope root keys certify
rotating issuer keys; the offline life of trust is the issuer certificate's `exp`.
Internal applications (`README.md` section 4) MAY share the port, the responder and the
discovery name defined here (sections 5 and 6.2); they are not specified here.

Sections 2.2, 3.2 to 3.4, 4.1 rules 0, 7 and 9, 4.3, 7 and 8 bind the issuer and the
device; the reference SDK implements the client role (sections 4.2, 4.4, 5.3, 6) and
the shared objects. Section 12 records where the reference implementation chose a
conservative reading.

Key words MUST, SHOULD, MAY as in `README.md` section 2.

## 0. Summary (informative)

- **Cloud stays the authority.** When the control plane answers, sessions use the normal
  grant (`grant.md`) and ICE (which prefers a direct host pair, `paths.md` 3). The LAN
  path (this document) is used only when the control plane is unreachable (section 6.1)
  or the caller selects LAN-only. An established LAN session is never migrated.
- **Offline authority = two backend-signed objects**, both signed by a root-certified
  standard issuer key (`trust.md` 3) under NEW signing domains, each delivered with
  the issuer certificate of its signing key so it verifies offline against embedded
  roots alone:
  - a **device certificate** (binds `dev`, `org`, `fleet`, `device_pub`, a discovery key),
    pushed to the device in the device-auth v2 onboard/renew response beside
    `edgewire_trust`;
  - a **LAN credential** (binds a principal's persistent hybrid **holder key** to a device
    and/or fleet scope and a target set, up to 30 days), issued over HTTPS.
- Transport: separate ALPN `edgewire-lan`, plain UDP (no ICE/NATS/TURN), the existing
  QUIC/TLS profile and stream/flow engine, a new Auth message carrying the LAN
  credential in place of the grant. SID prefix `lw_`.
- Discovery: callers address the device by UUID (`Open{DeviceID}`, `admrl ssh <uuid>`);
  on the wire the client asks mDNS (`github.com/pion/mdns/v2` as client) for an A/AAAA record
  of a keyed name `HMAC(disc, uuid)` derived from the device certificate it already
  holds; the device answers queries only (no announcements, no DNS-SD). Direct-address
  fallback.
- No new trust constant: a LAN credential and a device certificate never outlive the
  issuer certificate that signed them (section 1); the agent's 14 d `trustMaxAge`
  applies only to legacy (uncertified) entries.
- Usage: unchanged v2 records signed by the device; attribution via a device-signed
  LAN binding message to the LAN credential's durable issue-time record.
- LAN listener is off by default, enabled per configuration and per service.
- Owner decisions: section 11.

## 1. Signed object envelope

The grant envelope hard-wires its domain (`grant.md` 3). LAN objects therefore use the
signed-object envelope of `trust.md` 2 with their own domains; the grant verifier is
not modified.

```
Signed = { "kid": tstr, "body": bstr, "sig_ed25519": bstr, "sig_mldsa65": bstr }
signed bytes = domain || body          ; body = the CBOR bytes in "body"
```

| Object | `domain` (ASCII, no terminator) | body `v` |
|---|---|---|
| Device certificate | `edgewire-device-cert` | 1 or 2 |
| LAN credential | `edgewire-lan-cred` | 1 or 2 |

`kid` and `KID(pub)` exactly as `grant.md` section 1. Signatures: Ed25519 and ML-DSA-65
(deterministic, empty context), both REQUIRED (`wire.md` 1). JSON form (HTTPS): same
key names, byte strings standard base64 (as `control-plane.md` 2.1). Body CBOR:
deterministic encoding (RFC 8949 4.2 core), a map with exactly the listed keys, no
duplicates, no unknown keys (as `grant.md` 3 rule 1). Public keys in v1 bodies use the
grant's legacy form `{ "ed25519": bstr(32), "mldsa65": bstr(1952) }`; v2 bodies use the
tagged form `{ "ed25519": bstr(32), "pq": { "alg", "key" } }` of `grant.md` 1.3. The
issuer signs v2 when the body's key (`device_pub`, `holder_pub`) is not ML-DSA-65, else
v1; v1 and v2 differ only in `v` and that key's form. The envelope and its issuer
signatures are the same for both.

Domain strings were chosen so that none is a prefix of another existing EdgeWire domain
(`edgewire-grant`, `edgewire-auth`, `admrl-edgewire-usage`, `admrl-rescue-grant`): they
diverge from `edgewire-grant`/`edgewire-auth` at byte 9.

**Trust (issuer chain, `trust.md`).** Both objects MUST verify against a **certified**
issuer entry with `scope: "standard"` (`trust.md` 3.2/3.3). Legacy (directly trusted,
uncertified) issuer entries MUST NOT be accepted for LAN objects, so every offline
decision is bounded by a certificate `exp` rather than by a cache-age constant.
Rescue-scope entries MUST be ignored for LAN objects.

**Never outlive the signer.** Let `IC` be the issuer certificate of the signing `kid`.

- The issuer MUST NOT sign a device certificate or LAN credential with
  `exp > IC.exp`; it clamps the requested lifetime to `IC.exp` (and reports the clamped
  `expires_at`), or picks a newer key whose certificate covers it (`trust.md` 7).
- Every verifier MUST reject an object with `exp > IC.exp` and MUST reject it once
  `IC` has expired or its `kid` is revoked (`trust.md` 3.3, 4.2), even if the object's
  own `exp` has not passed.

**Carrying the certificate.** A verifier that is offline may never have seen the newest
issuer certificate. Therefore each LAN object travels with `IC`: the issue response
(3.2) returns `issuer_certs` covering the credential and every device certificate;
devices receive `IC` for their device certificate in the renew bundle (2.2); and LAN
Auth (4.4) carries `IC` for the credential (client to device) and for the device
certificate (device to client). A verifier MUST verify a carried `IC` against its own
embedded roots before use and MAY add it to its trust set.

## 2. Device certificate

### 2.1 Body (v1, v2)

| key | type | rule |
|---|---|---|
| `v` | uint | 1 (legacy-form `device_pub`) or 2 (tagged-form `device_pub`, section 1) |
| `dev` | tstr | lower-case UUID, the device id |
| `org` | tstr | lower-case UUID, the device's organisation at issue |
| `fleet` | tstr | lower-case UUID of the device's fleet (flotilla), or `""` if none |
| `device_pub` | map | the device's bound hybrid identity (identity v2) |
| `disc` | bstr(16) | discovery key, random per (device, org); section 5.2 |
| `lan_port` | uint | UDP port of the LAN listener, 1..65535 (from configuration, default 47740) |
| `scope` | tstr | MUST be `standard` and equal the trust entry's scope |
| `nbf`, `exp` | int | Unix seconds; `exp - nbf` at most 2 678 400 (31 d); `exp` at most the signing issuer certificate's `exp` |

`fleet` in a valid certificate is the proof of fleet membership for fleet-scoped
credentials (owner decision D4): the device never asserts its own fleet.

### 2.2 Issuance and delivery

- The backend mints a certificate only for a device with `IdentityVersion >= 2` and both
  key halves whose organisation is LAN-entitled
  (section 8.3), or for which an internal LAN application is enabled (the certificate is
  a device identity statement, not an authorisation; internal uses are outside this
  document). Otherwise the field is omitted.
- Validity (owner decision D1): `nbf = now - 60`,
  `exp = min(now + org lan_max_ttl + 1 d, now + 31 d, IC.exp)`. The device renews daily,
  so a certificate is replaced long before expiry while online. **The certificate
  lifetime is the maximum time a device can stay offline and still accept LAN
  sessions** (clients reject an expired device certificate, section 4.2). The extra
  day covers the renew interval so a credential issued just before the device went
  offline is not cut short by the certificate. Because the issuer signs only with keys
  whose certificate has at least the needed life left (`trust.md` 7), the `IC.exp`
  clamp binds only during an issuer-key incident.
- A change of the device's fleet, organisation, LAN port or `disc` re-mints the
  certificate at the next renew.
- `disc` is stored per host (new field), generated on first mint, regenerated when the
  device changes organisation or is decommissioned. It is not otherwise exposed.
- Delivery: new key in the CBOR onboard/renew response struct:

```
edgewire_device_cert : Signed            ; omitted when not entitled / no identity v2
edgewire_lan         : { "server_time": int, "min_nbf": int,
                         "revoked": [ { "id": tstr, "exp": int } ] }   ; section 3.4
edgewire_trust_bundle: TrustBundle       ; trust.md 7, CBOR; carries IC of the device cert
```

  Old agents decode the response with default `cbor.Unmarshal`, which ignores unknown keys, so the
  addition is compatible. The agent applies all three only under the same transport
  check as `edgewire_trust`, and
  applies the device certificate only after its `IC` verifies against the agent's
  embedded roots. `edgewire_trust_bundle` is introduced by the issuer-chain work
  (wave 0) and is not LAN-specific.
- Clients obtain certificates (a) in the LAN credential bundle at issue and refresh
  (section 3.3) and (b) in-band from the device during LAN Auth (section 4.4). The
  in-band certificate is authoritative; the bundle copy is used for discovery
  (section 5) and as a fallback pin.

## 3. LAN credential

### 3.1 Body (v1, v2)

| key | type | rule |
|---|---|---|
| `v` | uint | 1 (legacy-form `holder_pub`) or 2 (tagged-form `holder_pub`, section 1) |
| `id` | tstr | `^lc_[0-9a-f]{20}$`, unique, issuer-chosen |
| `application` | tstr | MUST be `workload-forward` |
| `org` | tstr | lower-case UUID, the issuing organisation |
| `principal` | tstr | `user:<id>` or `service_account:<id>` |
| `scope` | tstr | MUST be `standard` |
| `holder_pub` | map | the holder's persistent hybrid public key |
| `devs` | [tstr] | 0..256 device UUIDs, sorted bytewise, unique |
| `fleets` | [tstr] | 0..16 fleet UUIDs, sorted bytewise, unique |
| `targets` | [tstr] | 1..32 service names, same rules as `grant.md` 1.1 `targets` |
| `preset` | tstr | `default`, `low-latency`, `bulk` (`wire.md` 2.3) |
| `limits` | map | `{ "mbps": uint, "streams": uint, "sessions": uint }`; `streams` as grant (<= 4096, 0 = 256); `sessions` 1..16 concurrent LAN sessions per device for this credential |
| `nbf`, `exp` | int | Unix seconds; `exp - nbf` at most 2 592 000 (30 d) |

`devs` and `fleets` MUST NOT both be empty. There is no `rev`, no `ice_servers`, no
`paths` (LAN only, no relay), no `liveness` (no ICE; QUIC idle and keepalive come from
`preset`), no `overrides` (kept out of v1 to bound the offline surface).

### 3.2 Issue

`POST /v1/edgewire/lan/credentials`, envelope and errors as `control-plane.md` 1.

Authentication: a CLI token (`admrl_cli_`) or a service-account JWT (from
`/v1/oauth/token`). Rejected with 403 `unsupported_credential`: `admrl_ew_` tokens,
personal API tokens, portal session JWTs (the holder key must live in the client
process, not the browser). Owner decision: no personal API tokens.

```
Request  { "holder_pub": ClientPub, "devices": [uuid]?, "fleets": [uuid]?,
           "targets": [string], "preset": string?, "ttl_seconds": int? }
Response { "id": string, "credential": Signed, "expires_at": RFC3339,
           "device_certs": [Signed], "issuer_certs": [SignedObject],
           "trust": TrustBundle,
           "scope": { "organisation_id", "devices", "fleets", "targets" } }
```

Authorisation, evaluated at issue time with exactly the checks of a session open, for the request's
principal: account lock; FGA relation `edgewire` on `managed_host:<dev>` for each device and on `flotilla:<fleet>` for
each fleet; organisation
entitlement plus the LAN entitlement (8.3);
configured services: for each device the targets are LAN-enabled configured services, for
each fleet the targets are LAN-enabled services of the fleet's assigned configuration.
`ttl_seconds` default org `lan_default_ttl` (7 d), at most org `lan_max_ttl` (<= 30 d,
customer-requested and accepted by the owner), and the credential's `exp` is further
clamped to the `exp` of the signing issuer certificate (section 1); `expires_at` reports
the clamped value.
A LAN credential is deliberately NOT clamped to its parent credential's expiry; the edgewire-token clamp does not apply.

Before returning, the issuer MUST persist the durable record (section 7.1). Errors:
those of `control-plane.md` 4.1 plus 403 `lan_not_entitled`, 400 `ttl_too_long`.
`device_certs` holds the current certificate of every device in scope that the
principal may open (fleet scope: at most 256, most recently seen first).
`issuer_certs` holds the issuer certificate of every `kid` that signed the credential or
a listed device certificate; `trust` is the current bundle (`trust.md` 7) so the client
can store fresh certificates and revocation lists for offline use.

A principal holds at most 50 unexpired LAN credentials per organisation (429
`too_many_credentials`).

### 3.2.1 Automatic issue (`lan_available`)

The session open response (`control-plane.md` 4.1) carries `"lan_available": true`
when, at open time, all of these hold: the organisation has the LAN entitlement (8.3);
the device holds a current device certificate (2.2); the opened service is a
LAN-enabled service (8.1) of the device's configuration; and the request was
authenticated with a credential this endpoint accepts (CLI token or service-account
JWT). Otherwise the field is absent (false). It is advisory: it grants nothing, and
the issue endpoint re-checks every condition.

After every successful cloud Open whose response had `lan_available`, the client keeps
a credential for exactly `(organisation, device, service)` (6.3): it issues one with
the same parent credential, targets `[service]`, the organisation's default lifetime
and its own holder key, at most once per hour per tuple, in the background, never
delaying or failing the Open. A client with a stored credential for the organisation
refreshes it the same way even when the field is absent. Nothing else triggers an
issue, so a client of an organisation, device or service without LAN makes no LAN
call and writes nothing. `lan = never` disables it. Credentials stay strictly per
organisation: issued in, stored under and only usable within the organisation of the
session that triggered them (4.1 rule 6, 4.2 rule 4).

### 3.3 Refresh, list, revoke

- `GET /v1/edgewire/lan/credentials/{id}/device-certs`: re-runs FGA for the credential's
  scope and returns `{ "device_certs": [Signed], "issuer_certs": [SignedObject],
  "trust": TrustBundle }`. Used by clients while online to keep
  certificates and discovery keys current without re-issuing.
- `GET /v1/edgewire/lan/credentials`: the caller's own; organisation admins see all.
- `DELETE /v1/edgewire/lan/credentials/{id}`: owner or organisation admin. Effects in 3.4.
- Cascades: user disabled, removed from org, service account
  or the issuing key deleted, organisation LAN entitlement switched off (raises `min_nbf`).
  `admrl logout` does not revoke by default.

### 3.4 Revocation delivery (bounded, expiry-pruned)

- **Pushed list**: every renew response (2.2) carries `edgewire_lan.revoked`: ids of
  revoked, unexpired credentials of the device's organisation whose scope includes the
  device or its fleet, sorted by `exp`, at most 1024 entries. Entries are pruned once
  `exp` passes. If more than 1024 qualify, the backend raises `min_nbf` to the `nbf`
  of the newest dropped entry + 1 (every credential issued at or before it is refused)
  and logs it.
- **`min_nbf`**: the device MUST reject credentials with `nbf < min_nbf`. Mass
  revocation (org LAN switched off, org-wide incident) sets it to now.
- **Online push**: on revoke the backend also publishes `cmd.<dev>.ew.lan.revoke`,
  CBOR `{ "id": tstr }` or `{ "min_nbf": int }`, to each device in scope (best effort,
  like `ew.close`, `control-plane.md` 7.1). It only restricts, so it is unsigned like
  `ew.close`. The device adds it to the revoked set until the next renew list replaces
  the set, and closes live sessions of that credential with `REVOKED` (3).
- The device persists the revoked set, `min_nbf`, its certificate, the issuer
  certificates and revocation lists of the bundle (`trust.md` 4.2 state: highest
  `seq`, revoked kids) and the clock floor with its trust cache, so a reboot while
  offline keeps them.
- Issuer-key revocation (`trust.md` 4) is distinct: it disables every LAN credential and
  device certificate signed by that key at once, on every verifier that has received
  the list.

## 4. Verification

### 4.1 Device: LAN credential (in this order)

Let `now_eff` be the device's effective time (4.3), `C` its own current device
certificate.

0. LAN is enabled by configuration (section 8.1); `C` exists, verifies (4.2 rules 1-3
   with `now_eff`) and `C.device_pub` equals the device's own key. Otherwise refuse with
   `DISABLED` (11).
1. Decode `Signed` (at most 32 KiB) and `body` strictly (3.1).
2. Resolve `kid` to a certified issuer entry of scope `standard` (`trust.md` 3.3) from the
   device's trust set or from the issuer certificate carried in `LANAuth.ic` (4.4),
   verified against the device's embedded roots and its revocation state; legacy
   entries do not count. Both signatures verify over `"edgewire-lan-cred" || body`, and
   `exp <= IC.exp`.
3. `v` 1 or 2 with `holder_pub` in that version's form, `application == "workload-forward"`,
   `scope == "standard"`; formats of 3.1.
4. `exp - nbf <= 2592000`.
5. Time: reject if `now_eff + 30 s < nbf`; `GRANT_EXPIRED` (2) if `now_eff - 30 s >= exp`;
   `REVOKED` (3) if `nbf < min_nbf` or `id` is in the revoked set.
6. `org == C.org`, and `C.dev` in `devs` or (`C.fleet != ""` and `C.fleet` in `fleets`);
   otherwise `GRANT_INVALID` (1).
7. Every target is a LAN-enabled service (8.1) of the currently leased workload,
   resolved through the same resolver and lease as cloud sessions: the services
   snapshot and binding semantics of `wire.md` 9.3 apply unchanged (binding end ->
   `REVOKED`). Otherwise `TARGET_DENIED` (4). Customer forwarding stays exclusively on
   the workload namespace lease (`CONTAINER_FORWARDING.md`); there is no host target.
8. The client's Auth (4.4) verifies with `holder_pub`; otherwise `AUTH_FAILED` (8).
9. Admission: live LAN sessions of this credential `< limits.sessions`, device LAN
   sessions `< lan.max_sessions` (8.1), else `LIMIT_EXCEEDED` (6) / `BUSY` (10).

On any failure the device closes the QUIC connection with the code and MUST NOT send
its certificate or any service information first.

### 4.2 Client: device certificate

1. Decode strictly; resolve `kid` to a certified `standard` issuer entry from the
   client's trust set or the carried `LANAuth.ic` (4.4), verified against the client's
   embedded roots and its stored revocation state; both signatures over
   `"edgewire-device-cert" || body`.
2. `v` 1 or 2 with `device_pub` in that version's form, `scope == "standard"`, formats,
   `exp - nbf <= 2678400`, `exp <= IC.exp`.
3. Client clock: reject if `now + 30 s < nbf` or `now - 30 s >= exp`.
4. `dev` equals the device the caller asked for; `org` equals the credential's `org`.
5. If the address came from discovery, the queried name was derived from this
   certificate's `disc` and `dev` (5.1); otherwise (explicit or cached address) `dev`
   still MUST equal the requested device.
6. The device's Auth (4.4) verifies with `device_pub`.

### 4.3 Device clock rules (RTC-less boards)

- The device keeps a persisted **floor** `F`: the maximum of authenticated times only:
  `edgewire_lan.server_time` and `edgewire_trust_bundle.server_time` of the last renew
  (TLS-authenticated, 2.2), the trust cache `received_at`, `C.nbf`, the `issued_at` of
  the newest accepted revocation list and the `nbf` of the newest accepted issuer
  certificate, each advanced by monotonic uptime elapsed since it was observed. Wall-clock readings MUST NOT raise `F` (a forward-spoofed NTP would
  otherwise lock LAN out persistently).
- `now_eff = max(wall clock, F)`. `F` is written to the EdgeWire state dir at most hourly
  and on clean shutdown.
- Existing agent persistence is not sufficient on its own: `/admrl/conf/last_known_time`
  is written on clean shutdown and every 12 h only when
  `Year() > 2026`, i.e. not at all this year.
  It MAY seed `F` at boot but is not an authenticated source.
- Residual: if the device was powered off while offline, `now_eff` lags real time by the
  off period, so an expired credential remains acceptable for that long (section 9).

### 4.4 LAN Auth exchange

After the QUIC handshake (`wire.md` 2, ephemeral Ed25519 certificates, SPKI hashes as
2.4) both sides derive the session id:

```
sid = "lw_" || hex(ExportKeyingMaterial("edgewire lan sid", context = empty, length = 10))
```

so the id is unique per connection and cannot be chosen or replayed by either side.

The first control message (`wire.md` 5.1 framing, at most 96 KiB: room for a version 2
`ic`, `trust.md` section 2.1) is from the client:

```
Msg{ t: "lan_auth", lan_auth: LANAuth }
LANAuth = { "role": "client"|"device", "cred": Signed?, "cert": Signed?,
            "ic": SignedObject, "sig_ed25519": bstr, "sig_mldsa65": bstr }
            ; version 2 (signer key not ML-DSA-65): "sig_pq": { "alg", "kid", "sig" }
            ; in place of "sig_mldsa65", as Auth v2 (wire.md 6.3)
signed bytes = "edgewire-lan-auth" || role || sid || SHA256(cred body) || SHA256(cert body or empty)
             || SHA256(signer SPKI) || SHA256(peer SPKI)
             || ExportKeyingMaterial("edgewire lan auth", context = sid, length = 64)
```

- Client message: `role "client"`, `cred` present, `cert` absent, `SHA256(empty)` for
  the cert hash, `ic` = the issuer certificate of `cred.kid`; signed with the holder key.
- Device message (after 4.1 succeeds): `role "device"`, `cred` absent, `cert = C`,
  `ic` = the issuer certificate of `C.kid`; signature over the same layout with
  `SHA256(C.body)`; signed with the device key.
- `ic` is not covered by the Auth signature: it is self-authenticating (root
  signature) and only ever adds a key the verifier would accept anyway.
- Then each side sends `hello` as `wire.md` 6.2. Auth deadline 10 s after handshake
  (`wire.md` 4). Failure closes with `AUTH_FAILED`.
- The existing `AuthInput` is NOT changed; LAN uses a separate builder.

## 5. Discovery (device-UUID addressing)

### 5.0 Goal and choice

Callers name the device by UUID only: `Open(Options{DeviceID})`, `admrl ssh <uuid>`,
`admrl exec <uuid>`, `ssh root@<uuid>.admrl` (the alias the CLI's ProxyCommand form
already uses). This must resolve offline without the control plane.

Two designs were evaluated:

1. **Raw UUID name** (device answers `<uuid>.local`, or a DNS-SD instance named by the
   UUID). Rejected: every query broadcasts the UUID to the whole LAN segment (mDNS
   questions are multicast), every answer confirms it, and a passive observer builds a
   UUID -> MAC/IP map of the fleet, including on shared marinas, hotel and Starlink
   community LANs. UUIDs also appear in support tickets and dashboard URLs, so they
   are not secret and anyone can probe for a specific device.
2. **Keyed name** (chosen): the client still addresses by UUID; on the wire it asks for
   `N(C) = HMAC(C.disc, uuid)`, where `disc` is in the device certificate the client
   already holds with its credential. Observers see an opaque, per-(device, org) label;
   only holders of a credential covering the device can compute it.

### 5.1 Name derivation

```
label(C) = base32lower_nopad( HMAC-SHA256(key = C.disc, "edgewire-lan-name-v1" || C.dev)[0:15] )   ; 24 chars
N(C)     = label(C) || ".local."
```

`C.dev` is the ASCII lower-case UUID (36 bytes). The label is a valid DNS label (24 <=
63 octets, `[a-z2-7]`) and begins with a letter or digit.

### 5.2 Device responder

- The device answers mDNS (RFC 6762) questions of type A and AAAA for the single name
  `N(C)` and nothing else. It registers **no** DNS-SD service: no PTR/SRV/TXT/ANY
  answers, so `_services._dns-sd._udp` enumeration and service browsing reveal nothing.
  A query with more than one question, a response, or a non-zero opcode is ignored.
- **Query-only.** The device MUST NOT send unsolicited announcements, probes or
  goodbyes. A name change (new `C`) restarts the responder with the new name; the
  device stops it when LAN is disabled or `C` expires.
- The device MUST answer only by unicast to the querier: QU questions (unicast-response
  bit), legacy queries (source port not 5353) and queries sent to a unicast address. It
  MUST ignore QM questions from port 5353 sent to the multicast group, so answers are
  never seen by other hosts. Clients therefore query from an ephemeral port.
- Answers carry A/AAAA of the receiving interface only. Interfaces: those passing the
  device's ICE interface filter (no container, bridge, VPN or workload interfaces); IPv4 and IPv6
  ULA/global; link-local IPv6 is not answered (`paths.md` 2). Re-evaluated on network
  change.
- Record TTL 120 s. Rate limits: at most one answer per name, type and interface per
  second (RFC 6762 6); inbound mDNS processing at most 50 packets/s per interface.
- The responder MUST NOT answer for `<uuid>.local`, the hostname, or any other name.
- One responder serves every LAN application of the device: the name is a property of
  the device certificate, not of the application. It runs when any LAN listener runs
  (6.2).

### 5.3 Client resolution

Input: a device UUID, or a name `<uuid>`, `<uuid>.admrl` or `<uuid>.admrl.` (CLI and SSH
alias forms; any other suffix is not a LAN name). The client:

1. Parses the UUID (lower-cases it) and finds a stored, valid (4.2 rules 1-3) device
   certificate `C` for it in its LAN store (6.3) under any credential that covers
   the device. Without one, LAN is not available for that device (no query is sent).
2. Sends mDNS questions for `N(C)` type AAAA and type A (one query per family) from an
   ephemeral port, re-sent every 1 s, total budget 3 s per Open. After the first answer
   the client waits at most 250 ms for the other family.
3. Connects to each answered address at port `C.lan_port` (IPv6 first, then IPv4, 250 ms
   stagger, first successful handshake wins).

Fallbacks, in order, if no answer: an explicit address (`lan_addr` option / CLI
`--lan-addr host[:port]`), then the last address that completed 4.2 for this device
(cached in the store, from a previous LAN session or the host candidate of a previous
direct cloud session), then fail with `no_path`. A client MUST complete 4.2 (rule 4: `dev`
equals the requested UUID) for any address, so a wrong address only fails. The client
never sends the raw UUID in an mDNS question or anywhere outside the TLS-protected Auth.

### 5.4 Why the name resists enumeration

`disc` is 128 random bits known only to the device, the backend and principals holding a
credential covering that device. Without it, `N` is a PRF output unrelated to the device
UUID or organisation, so a LAN observer (even one holding a list of all device UUIDs)
cannot map queries or answers to devices or organisations and cannot test membership.
`disc` is regenerated on organisation change, so former members lose the mapping. The
name is stable per (device, org) and so as linkable as the device's MAC address on that
LAN, which the observer sees anyway; per-epoch rotation is not specified because it
would add clock dependence for no gain over the MAC. A former credential holder keeps
the mapping until `disc` changes; it gives location on that LAN only, never access.

## 6. Client decision rule and transport

### 6.1 When to use LAN

`lan` option: `auto` (default), `never`, `only`.

- `never`: this document is not used.
- `only`: go to LAN directly; no control-plane call.
- `auto`, and the client holds an unexpired credential covering (device, service):
  1. If the Client's **cloud-down marker** is set and younger than 30 s, go to LAN.
  2. Else run the normal Open (`client-api.md` 2.2) with a 5 s budget for the first
     control-plane response (connect + TLS + response headers) instead of the 30 s
     HTTP default.
  3. **Unreachable** means exactly one of: no HTTP response (DNS, connect, TLS, reset,
     or the 5 s budget expired); HTTP 502/503/504 whose body is not the backend
     envelope `{code,msg,data}` (an edge/proxy error page); or the backend's
     `device_unreachable`, because
     then the control plane cannot reach the device and cannot open a session either.
     On unreachable: set the cloud-down marker (except for `device_unreachable`) and
     go to LAN.
  4. Anything else is a cloud verdict and MUST NOT fall back to LAN: every 4xx
     (including 401/403/`edgewire_not_entitled`/`target_not_configured`), every
     enveloped 5xx, a grant or ICE/QUIC/Auth failure after the grant was issued.
- Without a covering credential `auto` behaves exactly as today.
- Switching back: the marker expires after 30 s; the next Open tries the cloud first
  again. Established LAN sessions are not migrated: they live until closed, idle, or
  credential `exp`. The pool key (`client-api.md` 6.1) gains the path class (`cloud` or
  `lan:<credential id>`), so after recovery new Opens create cloud sessions and do not
  join LAN ones.
- A LAN failure in `auto` returns the original control-plane error kind with the LAN
  reason attached (diagnostics), never a silent success on another path.

### 6.2 Transport

- ALPN exactly `edgewire-lan`; a peer offering anything else fails the handshake
  (`no_application_protocol`); `edgewire` peers never accept it and vice versa.
- QUIC/TLS profile, presets, bounds, control stream, streams, flows, reliability
  classes, priorities and error codes: `wire.md` 2, 5-9 and `reliability.md` unchanged.
  Parameters come from the credential's `preset` and `limits`.
- Path: a plain UDP socket with a real peer address (no ICE, no STUN, no TURN, no
  NATS, no signalling). QUIC sees the real address; active connection migration is
  disabled; a client address change ends the session on idle timeout (`NO_PATH`, 7) and
  the client re-opens. Usage path class `kind` is `direct` (`wire.md` 11.1).
- Device listener: UDP, default port 47740 (configurable, carried as `C.lan_port`),
  sockets bound per answered interface address (5.2), so nothing listens on the
  workload bridge; datagrams from the workload subnet are dropped. QUIC Retry (address validation) MUST be enabled.
- **One port, ALPN demux.** The same UDP port and QUIC listener serve `edgewire-lan`
  and internal LAN applications (`README.md` section 4) under their own ALPNs; the TLS
  handshake selects the handler by ALPN and a connection offering none of them fails
  with `no_application_protocol`. Chosen over two ports because: one firewall/NAT rule and
  one `lan_port` in the certificate; a single Retry/pre-auth budget for the device (two
  ports would double the unauthenticated attack surface and the caps); an internal
  listener's existence is not revealed by an extra open port; and the QUIC stack already
  dispatches on ALPN. Pre-auth caps below are shared across all ALPNs. Each ALPN is
  accepted only while its own enablement holds (customer: 8.1);
  a disabled ALPN is not offered in the server's ALPN list. At most 8 connections pending Auth, at most 10 new handshakes per source
  address per minute, failed Auth counts double.
- Lifetime: the session ends at credential `exp` with `GRANT_EXPIRED`. There is no
  renewal: a `renew` message is answered `renew_denied{code: UNSUPPORTED}` and the
  device sends no `expiring` notices. Also ended: `REVOKED` on revocation (3.4),
  binding end (4.1 rule 7), LAN disabled by configuration, or a new device certificate
  with a different `org`.
- Concurrency (owner decision D5): device-wide LAN cap `lan.max_sessions` (default 8),
  counted inside the device's customer session cap, and per
  credential `limits.sessions`.
- Informative (reference implementation): the session engine (streams, flows, FEC,
  scheduler, metering) and the direct-socket fast path are reused; ICE, signalling,
  NATS, the grant session policy and the `ew.open` replay guard are not used.

### 6.3 Holder key and credential storage (humans, machines, workloads)

The holder key is a persistent hybrid keypair generated by the client; its private
half never leaves the client. One store format for every client:

```
<lan_dir>/holder.key                 ; identity.Keypair.Save format, 0600
<lan_dir>/creds/<api-host>/<org>/<id>.json
    { "api", "org", "id", "credential": Signed, "device_certs": [Signed],
      "issuer_certs": [SignedObject],
      "addrs": { "<dev>": "host:port" }, "fetched_at": RFC3339 }      ; 0600, atomic rename
<lan_dir>/trust/<api-host>.json
    { "bundle": TrustBundle, "seq": { "<scope>": uint }, "revoked": [ { "kid", "until" } ] }
                                                                      ; trust.md 4.2 state
```

`lan_dir` resolution: `lan_dir` option, else `ADMRL_LAN_DIR`, else
`$ADMRL_CONFIG_DIR/lan` when `ADMRL_CONFIG_DIR` is set (the CLI config dir,
`client-api.md` 2.1.3), else `<user config dir>/admrl/lan`. Files are opened without
following a final symlink (O_NOFOLLOW); a group/world-readable `holder.key` is refused;
a group/world-writable store file is ignored. Every write is atomic (temporary file,
fsync, rename, directory fsync) with mode 0600 in a 0700 directory.

- **Humans (CLI)**: `admrl edgewire lan issue --device|--fleet ... --service ... [--ttl]`
  after `admrl login` (OAuth device login); `lan_dir` under the CLI config dir.
  `admrl edgewire lan list|revoke|refresh`. The CLI calls refresh opportunistically on
  each online `admrl edgewire` command. Every CLI command that takes a device accepts
  `<uuid>`, `<uuid>.admrl` and `<uuid>.admrl.` (including the host part of
  `ssh root@<uuid>.admrl` via `ssh-proxy`) and resolves it offline as 5.3; no
  name ever leaves the host except as the keyed `N(C)`.
- **Every SDK client (humans through the CLI, machines, workloads)**: automatic
  (3.2.1). When an online Open's response says `lan_available` and `lan != never`, the
  SDK ensures, at most once per hour, a credential for `(org, device, service)` with at
  least half its life left, issued with the parent credential the Open used (CLI login
  or service-account JWT; scope: the device, targets: the service, TTL: the org
  default) and stored with the holder key in `lan_dir` (default location above).
  Offline it uses what is stored, with no configuration. No agent involvement. The
  ensure runs in the background after a successful cloud Open and never delays or
  fails it.
- **Workloads specifically** keep the existing mounted key file and need a
  writable, persistent `ADMRL_LAN_DIR` (a configured volume). Rejected alternative:
  the agent fetches and mounts the LAN credential and holder key. It would require the
  agent (or backend) to generate and hold a workload's private holder key, put it in the
  plaintext-on-wire `SecretFiles` path, and give the agent a
  credential-minting role; the SDK-owned cache has no new trust boundary. Limit: a
  workload whose `lan_dir` is ephemeral loses LAN on restart while offline (Open
  returns `not_authenticated` with that reason).

## 7. Usage

### 7.1 Durable issue-time record (backend)

Collection `edgewire_lan_credentials`, written before the issue response (3.2), never
TTL-reaped (same retention rule as `edgewire_session_bindings`,
`docs/edgewire-usage-attribution.md` 5-18): `_id` (credential id), `org`,
`principal_kind`, `principal_id`, `parent_kind`/`parent_id`, `holder_pub_sha256`,
`body_sha256`, `kid`, `devices`, `fleets`, `targets`, `nbf`, `exp`, `issued_at`,
`revoked_at?`, `revoked_by?`.

### 7.2 Device

- For each LAN session the device emits v2 usage records exactly as today with `sid = lw_...` and `org = credential.org`.
- Before the session's first usage record it spools, in the same ordered spool, a **LAN binding** published to
  `edge.<dev>.ew.lan`:

```
{"v":1,"sid","dev","cred_id","cred_sha256","cert_sha256","started_at",
 "cert": Signed (JSON), "sig_ed25519","sig_mldsa65"}
signed bytes = "admrl-edgewire-lan-binding" || deterministic CBOR of
               {v,sid,dev,cred_id,cred_sha256,cert_sha256,started_at}
```

  `cred_sha256`/`cert_sha256` are hex SHA-256 of the credential and certificate bodies;
  `started_at` is `now_eff`. Message id `<sid>:bind`.

### 7.3 Backend admission

- Stream `EW_USAGE` gains subject `edge.*.ew.lan`. One stream keeps
  the binding ahead of its usage records in stream order.
- Binding admission: verify `cert` against the backend's own issuer-chain view (every
  certified standard key it has ever held, including expired and revoked ones: the
  backend is attributing bytes already carried, not authorising), `cert.dev == subject dev`, the binding signature with
  `cert.device_pub`, `cert_sha256`; look up `edgewire_lan_credentials` by `cred_id` and
  compare `cred_sha256`; require `cert.org == record.org`. Then insert
  `edgewire_session_bindings` `{dev, sid, org: record.org, device_pub: cert.device_pub,
  principal_kind: record.principal_kind, issued_at: started_at, lan_credential_id}`.
- Usage admission accepts `lw_` SIDs in addition to
  `ew_`
  and is otherwise unchanged: org from the binding, signature with the binding's
  `device_pub`, `missing_binding` -> retry.
- Quarantine reasons:
  `invalid_lan_binding` (decode/signature/cert), `unknown_lan_credential`,
  `credential_mismatch` (hash), `org_mismatch`, `subject_mismatch`. Usage of a credential
  revoked while the device was offline is admitted and billed (owner decision D6: the
  bytes were carried) and raises an audit event `edgewire.lan.revoked_use` with the
  device, credential and the revoke/start times. The same applies to a credential or
  certificate whose issuer key was revoked after the session started.
- Attribution is always the credential's issue-time organisation, never current host
  tenancy (`edgewire-usage-attribution.md` 22-27).

## 8. Configuration and state

### 8.1 Device configuration

`Configuration` keys in use: 1-4, 6-19.
`EdgeWireConfiguration` uses key 1, `EdgeWireService` 1-4.

```go
type EdgeWireConfiguration struct {
    Services []EdgeWireService `json:"services" bson:"services" cbor:"1,keyasint,omitempty,omitzero"`
    // LAN enables the offline LAN listener. Nil or Enabled=false: off.
    LAN *EdgeWireLAN `json:"lan,omitempty" bson:"lan,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
}
type EdgeWireLAN struct {
    Enabled     bool   `json:"enabled" bson:"enabled" cbor:"1,keyasint,omitempty,omitzero"`
    Port        uint16 `json:"port,omitempty" bson:"port,omitempty" cbor:"2,keyasint,omitempty,omitzero"`        // 0 = 47740
    MaxSessions int    `json:"maxSessions,omitempty" bson:"max_sessions,omitempty" cbor:"3,keyasint,omitempty,omitzero"` // 0 = 8, max 64
    Advertise   *bool  `json:"advertise,omitempty" bson:"advertise,omitempty" cbor:"4,keyasint,omitempty,omitzero"`  // nil = true: answer mDNS queries for N(C) (5.2); false: direct address only
}
// EdgeWireService gains:
    LAN bool `json:"lan,omitempty" bson:"lan,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
```

The listener runs iff `LAN.Enabled` and at least one service has `lan: true`. Only
`lan: true` services are LAN targets. A configuration change revokes LAN sessions like
cloud ones (`CONTAINER_FORWARDING.md`). Agents without this change ignore the new keys.

### 8.2 Device state

- `EdgeWire` gains `LAN *EdgeWireLANState`
  `cbor:"4,keyasint,omitempty"`: `{enabled, port, advertising, reason (why not
  advertising: no_cert, cert_expired, issuer_cert_expired, issuer_revoked, disabled,
  no_lan_services), certExpiresAt, issuerCertExpiresAt, revokedHeld, minNbf,
  revocationSeq, clockFloor}`.
- `EdgeWireSession`: `Kind` gains `"lan"`; new `CredentialID string`
  `cbor:"16,keyasint,omitempty"`. `Path` is `direct`.

### 8.3 Organisation entitlement (issuer)

`billing.EdgeWireEntitlements` gains
`LAN bool` (`bson:"lan"`), `LANMaxTTLDays int` (1..30, default 7),
`LANDefaultTTLDays int` (default 7, <= max). Staff-set like `Relay`.

## 9. Security considerations and explicit limits

- **No trust-cache constant.** LAN objects verify only against certified issuer
  entries, so the offline life of trust is the issuer certificate's `exp` (at most
  90 d for standard, `trust.md` 3.1), and no LAN object outlives it (section 1).
  The agent's `trustMaxAge = 14 d` remains only for legacy uncertified
  entries until their retirement and is not raised. An issuer-key compromise has an
  offline tail bounded by the shorter of the key's certificate `exp` and the LAN object
  `exp` (<= 31 d); online verifiers drop it at the next bundle with its revocation.
- **Offline window.** A LAN session needs, at once: credential unexpired (<= 30 d from
  issue), device certificate unexpired (`lan_max_ttl + 1 d`, <= 31 d from the device's
  last renew), both signing issuer certificates unexpired and unrevoked. With the
  owner's D1 rule the practical offline window equals the org's credential maximum.
- **No real-time revocation offline.** Revocation reaches a device only through renew
  (daily) or the online `ew.lan.revoke` push. An offline device honours a revoked
  credential until it expires or the device reconnects. Bound: credential TTL.
  Detection after the fact: `edgewire.lan.revoked_use` audit events (7.3).
- **Clock lag.** RTC-less boards that were powered off while offline run behind; an
  expired credential stays acceptable for the powered-off time (4.3). The floor
  prevents rollback below the last authenticated time; forward NTP spoofing only causes
  temporary denial, never persists.
- **LAN exposure.** A new UDP port on the device's LAN interfaces. Off by default,
  per-configuration opt-in, per-service opt-in, never on the workload bridge, QUIC
  Retry, pre-auth caps, no information before client Auth. Customer traffic still only
  reaches the leased workload namespace; no host target exists.
- **Holder key theft.** The holder key plus credential is a bearer of the credential's
  full scope until `exp` or revocation reaches the device. Mitigations: keys are
  persistent but local (0600, O_NOFOLLOW, never in the read-only secrets mount),
  narrow scopes, short default TTL (7 d), revoke cascades, 50-credential cap. The
  credential alone (it is shown to the device, and is inside TLS) is useless without
  the holder key.
- **Device key theft** lets an attacker impersonate that device on a LAN until its
  certificate expires; the device certificate cannot be revoked to offline clients.
- **Downgrade cloud -> LAN.** An attacker who blocks the control plane can force the LAN
  path. Both paths have equal cryptographic strength (same TLS groups, hybrid Auth);
  the LAN path only has weaker revocation freshness and no backend audit at open.
  Mitigations: authenticated backend refusals never fall back (6.1 rule 4), `lan:
  never` option, LAN is inert without a provisioned credential, sessions are logged
  with path class `lan`, and usage/bindings are audited on reconnect.
- **Discovery privacy.** No org or device id on the wire, in queries or answers (5.4);
  the device never announces. The client reveals its credential (org, principal,
  scope) only to an endpoint at an answered keyed name or an explicit address, inside
  TLS. An active attacker can answer any query (mDNS is unauthenticated); the result is
  a failed 4.2 check, never a session, but it can deny service: hence the explicit
  address fallback.
- **Clock floor and issuer certificates.** The floor (4.3) never moves backwards, so
  replaying an older bundle cannot revive an expired issuer certificate or roll back a
  revocation list (`trust.md` 4.2 rule 3, persisted `seq`).
- **Domain separation.** Different domains and `v` fields prevent a grant, device
  certificate, LAN credential, Auth or usage signature from being accepted as another
  (vectors in 10). The grant verifier is untouched.

## 10. Test vectors (`vectors/lan.json`)

Generated by `go test ./spec -update` from fixed seeds and checked byte for byte by
`go test ./spec`. Format: `{"version": "lan-1", "keys", "trust", "issuer_cert",
"domains", "cases": [...]}`, lower-case hex in `detail`; objects in JSON form (byte
strings standard base64). `trust` is the trust file of `trust.json` (roots only);
`issuer_cert` is the issuer re-certification of `trust.json` (kid `6e54318f004e048c`,
90 d). Each case has `kind`, `now`, the inputs, `expect` (`ok` or `reject`) and, for
rejections, `reason` and (credential cases) the device close `code` (4.1).

1. `device_cert`: body CBOR (including `lan_port`), SHA-256, `kid`, signed message
   prefix, both signatures (ML-DSA as length + SHA-256), with its issuer certificate.
2. `lan_cred`: device scope, fleet scope, both; sorted `devs`/`fleets`/`targets`; one
   case verified through an installed instead of a carried issuer certificate.
3. `lan_auth`: both roles: exporter outputs for `edgewire lan sid` and `edgewire lan
   auth` (fixed inputs), derived `sid`, SPKI stand-ins, signed bytes, signatures,
   framed control message digest.
4. `disc_name`: `disc`, `dev` -> `label`, `N`; the name forms `<uuid>`, `<uuid>.admrl`,
   `<uuid>.admrl.` and the upper-case UUID all map to the same device.
5. `lan_binding`: binding CBOR, signed bytes prefix, signatures, JSON.
6. Negative: credential signed under `edgewire-grant`; a grant v3 presented as LAN
   credential; LAN credential presented to the `edgewire` grant verifier; certificate
   signed by a rescue-scope key; `exp - nbf = 2592001`; expired by 31 s; `nbf < min_nbf`;
   revoked id; device not in `devs` and fleet not in `fleets`; `org` mismatch with the
   certificate; unknown key in body; duplicate map key; 33 targets; reserved target
   `ssh`; oversize (more than 32 KiB); Auth signed with the `edgewire-auth` domain;
   binding with wrong `cert_sha256`; credential signed by a legacy (uncertified)
   issuer entry; credential `exp` one second past its issuer certificate `exp` (and
   the boundary case `exp == IC.exp`, accepted); device certificate whose issuer `kid`
   is in an accepted revocation list; `LANAuth.ic` signed by an issuer key instead of
   a root; device certificate `exp - nbf = 2678401`; device certificate `lan_port` 0.
7. Regression: every vector file that predates `lan.json` (`grant_v3.json`,
   `grant_successor.json`, `auth.json`, `frames.json`, `device_open.json`,
   `reliability.json`, `lossy.json`, `usage.json`, `trust.json`) is byte-identical
   (pinned SHA-256 in `spec/trust_vectors_test.go`).
8. Version 2 bodies and LANAuth version 2 (ML-DSA-87 device and holder keys) are in
   `vectors/identity_v2.json` (`grant.md` 1.3), checked the same way; `lan.json` is
   unchanged.

## 11. Owner decisions

- D1: device certificate life = org `lan_max_ttl` + 1 d, at most 31 d.
- D2: no trust-cache constant; LAN objects verify only through the issuer chain.
- D3: workload holder key and credentials in a writable persistent `ADMRL_LAN_DIR`
  managed by the SDK (6.3), not mounted by the agent.
- D4: fleet-scoped credentials, membership proven by `C.fleet`.
- D5: port 47740 with QUIC Retry; LAN sessions count inside the device session cap.
- D6: usage of a credential revoked while offline is billed and audited.
- D7: issuer certificate bounds 90 d standard / 31 d rescue, 48 h publish-before-use
  (`trust.md` 3.1, 7).
- D8: one shared UDP port for every LAN application, demultiplexed by ALPN (6.2).
- LAN credential lifetime up to 30 d.
- Decision rule: prefer LAN only when the cloud is unreachable (6.1). Online sessions
  keep using the cloud grant and ICE, whose direct paths already probe and upgrade
  from relay.

## 12. Conservative readings in the reference implementation

1. **Responder.** The device responder is a small A/AAAA-only mDNS responder, not
   pion's `mdns.Server`: pion's server reads a concrete multicast socket internally,
   so the required unicast-only filter (5.2) and the inbound cap cannot be layered on
   it. Clients still query with pion (`QueryAddr`). The wire behaviour is the
   behaviour of 5.2.
2. **Active migration.** The QUIC stack has no switch that disables active connection
   migration, so the device closes a LAN session with `NO_PATH` when the peer address
   of the connection changes (6.2); the client re-opens.
3. **Stream limit.** The QUIC handshake completes before the credential is known, so
   the device uses the default preset's transport parameters and enforces the
   credential's `limits.streams` at stream admission (`LIMIT_EXCEEDED`).
4. **Close codes of 4.1.** Verification failures map to `GRANT_EXPIRED` (expired),
   `REVOKED` (`min_nbf`, revoked id, revoked issuer kid) and `GRANT_INVALID`
   (everything else, including an untrusted or expired issuer certificate).
5. **Unreachable (6.1 rule 3).** `device_unreachable` counts only with HTTP 504 or
   409; a transport error or edge page on the service-account token request counts as
   unreachable like one on the session request. A cancelled caller context is never
   unreachable. The cloud-down marker is kept per control-plane URL.
6. **Services on LAN.** The LAN Auth exchange carries no service list. A client opens
   a Reliable connection as a byte stream and, if the device answers
   `RELIABILITY_UNSUPPORTED` (a `udp` service), as a message stream; other
   reliability classes open flows.
7. **Refresh scope.** The SDK's refresh (3.2.1, 6.3) issues a first credential only
   after an Open whose response carried `lan_available`, or for an organisation that
   already has a stored credential; a client without LAN makes no LAN call.
8. **`LANOnly` without a cloud credential.** `lan = only` needs no cloud credential;
   the organisation (and API, to locate the store) come from the options or
   `ADMRL_ORG`/`ADMRL_API`.
9. **Path policy.** `relay-only` disables LAN in `auto` and is invalid with `only`
   (a LAN path is always direct).
10. **`auto` needs a cloud credential.** `auto` first resolves the cloud credential
    (`client-api.md` 2.1.1); if none resolves, Open fails as before and does not try
    LAN. A caller whose cloud login may have lapsed offline selects `only`.
