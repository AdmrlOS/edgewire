# Grants (grant version 3)

Normative. Defines the customer grant. Internal (rescue) grants carry their own
internal version and are not specified here; no other customer grant version
exists and every other `v` is rejected.

## 1. Structures

```
SignedGrant = { "kid": tstr, "grant": bstr, "sig_ed25519": bstr, "sig_mldsa65": bstr }
signed bytes = "edgewire-grant" || grant        ; grant = the CBOR bytes in the "grant" field
```

The signing domain string is `edgewire-grant`; the signed `v` field separates
payload schemas. JSON form (HTTPS): same key names,
byte strings in standard base64.

`KID(pub)` = lower-case hex of the first 8 bytes of SHA-256(`ed25519_pub` ||
`mldsa65_pub`).

### 1.1 Grant map (v3)

| key | type | rule |
|---|---|---|
| `v` | uint | MUST be 3 |
| `rev` | uint | revision, MUST be at least 1; 1 on first issue, strictly increasing across every re-issue of the same `sid` (section 5) |
| `application` | tstr | MUST be `workload-forward` |
| `sid` | tstr | `^ew_[0-9a-f]{20}$` |
| `org`, `dev` | tstr | lower-case UUID |
| `principal` | tstr | `user:<id>` or `service_account:<id>` |
| `scope` | tstr | MUST be `standard` and equal the scope of the trust entry for `kid` |
| `client_pub`, `device_pub` | map | `{ "ed25519": bstr(32), "mldsa65": bstr(1952) }` |
| `targets` | [tstr] | 1..32 service names, each `^[a-z][a-z0-9_-]{0,63}$`, sorted ascending bytewise, no duplicates, none equal to `ssh`, `exec`, `debug` |
| `paths` | map | `{ "relay": bool }` (customer grants have no NATS packet path) |
| `ice_servers` | [map] | 0..8; `{ "urls":[tstr], "username": tstr, "credential": tstr }`; schemes `stun stuns turn turns`; TURN entries need credentials; if `paths.relay` is false there MUST be no `turn`/`turns` entry |
| `preset` | tstr | `default`, `low-latency`, `bulk` |
| `overrides` | map | optional keys `max_idle_ms keepalive_ms stream_win_init stream_win_max conn_win_max max_streams`; bounds in `wire.md` section 2.3 |
| `limits` | map | `{ "mbps": uint, "streams": uint }`; streams at most 4096, 0 means 256 |
| `liveness` | map | `{ "ice_keepalive_ms": uint, "ice_disconnected_min_ms": uint, "ice_disconnected_max_ms": uint, "restart_grace_ms": uint }`; ranges and constraint in `paths.md` section 7.1 (Fast: 500, 1500, 4000, 250; Economy: 2000, 5000, 15000, 1000) |
| `nbf`, `exp` | int | Unix seconds; `exp - nbf` at most 3600 |

All keys are REQUIRED when encoding. A grant containing a key not listed above
MUST be rejected (rule 1 of section 3). `targets` ordering is part of validity so
that set comparison is a byte comparison.

`principal` names the authenticated caller that requested the session. It is
informational for the device and authoritative for the pool key in
`client-api.md` section 6: a session is never shared across principals.

### 1.2 Trust entries

A verifier holds a set of `{kid, scope, ed25519, mldsa65}`. Distribution format
(JSON array, padded URL-safe base64 halves, `kid` MUST equal `KID(pub)`, empty
array is an error) is in `control-plane.md` section 6. A customer client MUST
verify against `scope: "standard"` entries only. Entries with `scope: "rescue"`
MUST be ignored by customer clients and customer device handlers.

## 2. Signing

The issuer signs `"edgewire-grant" || grant` with Ed25519 and with ML-DSA-65
(deterministic, empty context). Both signatures go in the SignedGrant. The
issuer MUST NOT sign a grant that fails section 3 rules 2 to 9.

## 3. Verification

A verifier (client before dialling; device before accepting; issuer before
renewing or upgrading) MUST, in this order:

1. Decode `grant` as a CBOR map with no duplicate keys, exactly the keys of
   section 1.1, correct types.
2. Look up `kid` in its trust set; reject if unknown. Both signatures MUST verify
   over the received bytes. The entry's `scope` MUST equal `grant.scope`.
3. Require `v == 3`, `application == "workload-forward"`, `scope == "standard"`.
4. Check `sid`, `org`, `dev` formats, `principal` prefix, `targets` constraints
   (count, regex, order, uniqueness, reserved names), `paths` has only `relay`,
   `ice_servers` constraints, `preset`, and `overrides`/`limits`/`liveness` bounds.
5. Check `exp - nbf <= 3600`.
6. Check time: reject if `now + 30 s < nbf` or `now - 30 s >= exp`.
7. Check public key lengths.
8. A client additionally MUST check `grant.dev` equals the device it asked for,
   `grant.org` the organisation it asked for, and `grant.client_pub` equals its
   own session public key.
9. A device additionally MUST check `grant.dev` equals its own device id,
   `grant.device_pub` equals its own public key, and that every entry of
   `targets` is a service currently offered for this application
   (`wire.md` section 9.3).

Verifiers MUST apply rule 3 before dispatching on `application`. An
unrecognised `application` or `v` is a rejection, never a fallback.

## 4. Session lifetime and renewal

A grant's validity ends the session at `exp` with close code `GRANT_EXPIRED`
unless a later grant has been accepted. The issuer issues `exp = nbf + 900`
(RECOMMENDED); the client SHOULD request renewal at two thirds of the remaining
life and retry every 10 s on failure until `exp`.

Re-issue (renewal, upgrade, shrink) is always the same operation: the issuer
produces a new SignedGrant for the same `sid` and the client delivers it with the
`renew` control message (`wire.md` section 6.4). The verifier compares it with
the **last accepted** grant `old`. A verifier restoring from persistence resumes
with (last accepted grant, highest accepted `rev`, upgrade count)
(`RestoreTracker` in the reference implementation).

## 5. Re-issue rules

`nu` is acceptable as a successor of `old` iff all hold:

1. `nu` passes section 3 (device: using its own trust set).
2. These fields are byte-equal in `old` and `nu` after decoding: `v`,
   `application`, `sid`, `org`, `dev`, `principal`, `scope`, `client_pub`,
   `device_pub`, `paths`, `ice_servers`, `preset`, `overrides`, `limits`, `liveness`.
3. `nu.rev > old.rev`. A verifier MUST persist the highest accepted `rev` per
   session and MUST reject any `nu.rev <= highest`, even if an older grant is
   otherwise still valid (this prevents replay of a superset grant after a
   shrink). Only strictly increasing is required: the issuer mints
   `rev = highest issued + 1`, and a device that rejected an upgrade or never
   received a successor sees revisions that skip values.
4. `nu.exp >= old.exp` and `nu.nbf <= now + 30 s`.
5. Let `T_old`, `T_nu` be the target sets. Exactly one of:
   - **renewal**: `T_nu == T_old`;
   - **upgrade**: `T_old` is a strict subset of `T_nu`;
   - **shrink**: `T_nu` is a non-empty strict subset of `T_old`.
   A successor that both adds and removes a target MUST be rejected.
6. Upgrade only: a device MUST verify that every added target is a service of the
   current workload binding (the same check as for the first grant). If one is
   not, the device rejects the whole successor with `TARGET_DENIED` and keeps
   `old` in force; the session continues.
7. A session MUST NOT accumulate more than 16 upgrades. A device MUST reject the
   17th successor that is an upgrade with `LIMIT_EXCEEDED`.

Effects on acceptance: after an upgrade the new services are immediately open.
After a shrink the device MUST, within 1 s, abort every stream (`STOP_SENDING` and
`RESET_STREAM` with application code `TARGET_DENIED`) and close every flow bound
to a removed service, and MUST refuse new ones.

The issuer MUST apply to an upgrade the same authorisation as for a new session
restricted to the added services (see `control-plane.md` section 4.5) and MUST
refuse when the session record is not live, is owned by another principal, or has
been closed.

## 6. Security properties (informative, normative consequences above)

- Authority only widens through an issuer signature; neither the client nor the
  network can name targets to the device.
- Keys, principal, application, scope and organisation are immutable for a
  `sid`, so an upgrade cannot change who the session is or what it is for.
- `rev` makes the order of authority changes total; a stale superset cannot be
  replayed after a shrink.
- Target sets are bounded (32) and upgrade count is bounded (16).

## 7. Test vectors

`vectors/grant_v3.json`: encode of a v3 grant with `rev` and sorted targets,
signatures, `kid`; `vectors/grant_successor.json`: pairs (old, nu) with the
expected verdict for each rule 5 case (renewal, upgrade, shrink, mixed,
stale `rev`, changed `ice_servers`, changed `principal`, changed `liveness`, 17th upgrade). See
`vectors/CASES.md`.
