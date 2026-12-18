# Trust anchoring: root keys, issuer certificates, revocation

Normative. Defines how a verifier (client, device, issuer) decides which issuer
keys may sign grants and other issuer objects. The grant format, its signing
domain and its verification rules (`grant.md`) are unchanged; this document
defines the trust set that `grant.md` section 3 rule 2 looks keys up in.

## 1. Model

- A **root key** is a long-lived hybrid (Ed25519 + ML-DSA-65) key per scope. Its
  private half is held offline by the platform owner and is used only to sign
  issuer certificates and revocation lists (section 7). Verifiers embed root
  public keys at build time.
- An **issuer key** is a hybrid key held by the issuer (backend). It signs grants
  (`grant.md`) and other issuer objects. A verifier trusts an issuer key only
  while it holds a valid **issuer certificate** for it (section 3) signed by a root
  of the same scope, or while it is a **legacy issuer entry** (section 5.2).
- The chain has exactly one level: root -> issuer certificate -> issuer key ->
  grant. An issuer key MUST NOT certify another key. A root key MUST NOT be used to
  verify a grant or any object other than an issuer certificate or a revocation
  list, and an issuer key MUST NOT be used to verify an issuer certificate or a
  revocation list.
- Scopes: `standard` (customer) and `rescue` (internal, `README.md` section 4).
  Each scope has its own roots. A key MUST NOT appear in more than one scope or
  with more than one role. Customer clients and customer device handlers MUST
  ignore every `rescue` object.
- `KID(pub)` is as in `grant.md` section 1 for roots and issuer keys alike.

Informative: this replaces compiled-in issuer keys. Rotating an issuer key no
longer requires a client release, the issuer can hold several keys per scope with
overlap, and the offline lifetime of trust is carried by the certificate.

## 2. Signed object envelope

```
SignedObject  = { "kid": tstr, "body": bstr, "sig_ed25519": bstr, "sig_mldsa65": bstr }
signed bytes  = domain || body           ; body = the CBOR bytes in "body"
```

| Object | Signer | `domain` (ASCII, no terminator) | body `v` |
|---|---|---|---|
| Issuer certificate | root | `edgewire-issuer-cert` | 1 |
| Revocation list | root | `edgewire-issuer-revocation` | 1 |

`kid` is the signer's KID. Both signatures (Ed25519; ML-DSA-65 deterministic, empty
context) are REQUIRED over the exact received bytes. `body` is a deterministic
CBOR map (`README.md` section 6) with exactly the listed keys: unknown keys,
duplicate keys and wrong types MUST be rejected. A SignedObject larger than
16 KiB MUST be rejected. JSON form (HTTPS): same key names, byte strings in
standard base64, as `control-plane.md` section 2.1. Neither domain is a prefix of
another EdgeWire signing domain (`edgewire-grant`, `edgewire-auth`,
`admrl-edgewire-usage`, `admrl-rescue-grant`, or each other).

Public keys in bodies have the grant form `{ "ed25519": bstr(32), "mldsa65": bstr(1952) }`.

### 2.1 Version 2 (tagged signatures, root-signed objects only)

```
SignedObjectV2 = { "kid": tstr, "body": bstr, "sigs": [* Sig] }
Sig            = { "alg": tstr, "kid": tstr, "sig": bstr }
signed bytes   = domain || body          ; unchanged
```

The version is told by the key set: exactly `kid`, `body`, `sig_ed25519`,
`sig_mldsa65` is version 1 (above, unchanged); exactly `kid`, `body`, `sigs` is
version 2. Any other key set (both versions in one map included) MUST be rejected
as malformed. Only the objects of this document (issuer certificates and
revocation lists, signed by a root) may be version 2; every other object that
shares the envelope (LAN credentials, device certificates) stays version 1 and a
version 2 one MUST be rejected. A version 2 SignedObject is at most 64 KiB
(version 1 stays at most 16 KiB) and holds at most 16 `sigs`.

Algorithms (`alg`, exact strings; ML-DSA and SLH-DSA pure, empty context; the
registry of the admrl-core `sigverify` module, `vectors/sigverify/`):

| `alg` | public key bytes | signature bytes |
|---|---|---|
| `Ed25519` | 32 | 64 |
| `ML-DSA-65` | 1 952 | 3 309 |
| `ML-DSA-87` | 2 592 | 4 627 |
| `SLH-DSA-SHA2-192s` | 48 | 16 224 |

Verification against the root entry of the envelope `kid` (section 5): the entry
holds the keys `ed25519` (`Ed25519`), `mldsa65` (`ML-DSA-65`) and each of its
`keys`. A version 2 object verifies only when, for every key the entry holds,
`sigs` contains an entry with that `alg`, `kid` equal to the envelope `kid`, and a
signature valid under that key over the signed bytes (a key present means its
signature is required). `sigs` entries of another `kid`, an unknown `alg` or the
wrong size are ignored. A root entry with `keys` MUST reject a version 1 object;
a root entry without `keys` accepts version 1 (both signatures) and version 2
(Ed25519 and ML-DSA-65 entries). JSON form: same key names, `sig` in standard
base64.

Informative: a verifier that predates version 2 decodes the JSON or lenient CBOR
form of a version 2 object without signatures and rejects it (`signature`); its
strict CBOR decoder rejects it as malformed. An issuer MUST NOT send version 2
objects to verifiers that predate it. The root ceremony keeps signing version 1
until the production key ceremony.

## 3. Issuer certificate

### 3.1 Body (v1)

| key | type | rule |
|---|---|---|
| `v` | uint | MUST be 1 |
| `kid` | tstr | KID of `pub` |
| `scope` | tstr | `standard` or `rescue`; MUST equal the signing root's scope |
| `pub` | map | the issuer public key |
| `serial` | uint | at least 1; unique per root (audit and ceremony log) |
| `nbf`, `exp` | int | Unix seconds; `nbf < exp`; `exp - nbf` at most `MAXCERT(scope)` |

`MAXCERT(standard)` = 7 776 000 (90 d). `MAXCERT(rescue)` = 2 678 400 (31 d).

The same issuer key MAY be certified repeatedly (re-certification extends trust
without rotating the key). Certificates MAY be signed in advance with a future
`nbf`; the issuer publishes each only once it is valid.

### 3.2 Verification

A verifier accepting an issuer certificate MUST, in this order:

1. Decode the SignedObject and the body strictly (section 2).
2. Find the envelope `kid` among its **root** entries (section 5); reject if
   unknown, if the entry's `not_after` has passed, or if the verifier's context
   excludes the entry's scope (customer: `standard` only). Both signatures MUST
   verify over `"edgewire-issuer-cert" || body`.
3. `v == 1`, `scope` equals the root entry's scope, key lengths valid,
   `kid == KID(pub)`, `serial >= 1`.
4. `nbf < exp` and `exp - nbf <= MAXCERT(scope)`.
5. Time (section 6): reject if `now + 30 s < nbf` or `now - 30 s >= exp`.
6. `kid` is not a root KID, and is not revoked for `scope` (section 4).

On success the verifier installs `{kid, scope, pub, not_before = nbf,
not_after = exp}` in its trust set. If an entry for `kid` already exists, the
verifier keeps one entry whose `not_after` is the latest of all accepted
certificates (and legacy `not_after`, section 5.2) for that kid; a certificate for
an existing kid with a different `pub` is impossible (KID collision) and MUST be
rejected. A verifier MUST hold at least 16 certified entries per scope; beyond its
limit it drops the entries with the earliest `not_after` first.

Entries are removed when `not_after` passes, when revoked, and (devices) when a
bundle no longer lists them and they were never certified (legacy only).

### 3.3 Using an issuer entry

When `grant.md` section 3 rule 2 (or any issuer-signed object's equivalent rule)
finds a kid, the entry is usable only if `now + 30 s >= not_before` and
`now - 30 s < not_after`. After the object's signatures verify, the verifier MUST
additionally reject an object whose `exp` is greater than the entry's
`not_after` (an issuer key cannot authorise beyond its own certificate). These
checks wrap the unchanged grant verification; the grant bytes, domain and rules 1
to 9 are not altered.

## 4. Revocation list

### 4.1 Body (v1)

| key | type | rule |
|---|---|---|
| `v` | uint | MUST be 1 |
| `scope` | tstr | MUST equal the signing root's scope |
| `seq` | uint | at least 1; strictly increasing per scope across all roots of the scope |
| `issued_at` | int | Unix seconds |
| `exp` | int | `issued_at < exp`, `exp - issued_at` at most 15 552 000 (180 d) |
| `revoked` | [map] | 0..256 entries `{ "kid": tstr, "until": int }`, sorted by `kid` bytewise, unique |

`until` is the latest `exp` of any certificate issued for that kid; after it the
entry may be pruned. A list MUST NOT name a root KID (roots are withdrawn only by
client releases, section 8.1).

### 4.2 Acceptance

1. Decode strictly; envelope `kid` is a root of `scope` (as 3.2 rule 2); both
   signatures over `"edgewire-issuer-revocation" || body`.
2. Rules of 4.1 hold; time: reject if `now + 30 s < issued_at` or
   `now - 30 s >= exp`.
3. Let `S` be the highest `seq` the verifier has accepted for `scope` (0 if none).
   Reject if `seq < S`. If `seq == S` the `body` bytes MUST equal those of the
   accepted list (accepting it again is a no-op), else reject and report (root
   misuse). If `seq > S` accept.
4. On acceptance: every listed kid is removed from the trust set and refused until
   its `until`, even if a later certificate for it is presented. Entries of
   previously accepted lists remain in force until their `until`: a later list
   never un-revokes (an issuer key once revoked is never trusted again).

Devices MUST persist `S`, the revoked set and the list bytes with their trust
cache. Clients that keep state (CLI, SDK with a LAN state directory) MUST
persist them; a stateless client MUST apply at least the list delivered with its
current bundle. An expired list is not accepted as new input, but entries already
learned stay in force (rule 4).

## 5. Trust entries and the trust file

### 5.1 Entry roles

A verifier's configuration is a set of entries `{kid, scope, role, ed25519,
mldsa65, not_after?}` with `role` `root` or `issuer`. At most 2 `root` entries
per scope (overlap for root rotation). Issuer entries installed from certificates
(section 3) are runtime state, not configuration.

### 5.2 Legacy issuer entries

An `issuer` entry in configuration is a **legacy issuer entry**: an issuer key
trusted directly, as before this document. It is trusted for grants and other
issuer objects until its `not_after` (no `not_after`: no time bound from the
entry). Embedded legacy entries MUST carry `not_after`, set to the retirement
date of section 8.3. A legacy key MAY also be certified (section 8.2).
Until R is chosen (section 8.3 step 1) a build embeds no roots and its legacy
entries MAY omit `not_after`; a build that embeds roots MUST bound every embedded
legacy entry and MUST refuse an embedded set that does not.

### 5.3 File format (`control-plane.md` section 6)

JSON array of entries:

```
{ "kid": tstr, "scope": "standard"|"rescue", "role": "root"|"issuer"?,
  "ed25519": b64url, "mldsa65": b64url, "not_after": int?,
  "keys": [ { "alg": tstr, "key": b64url } ]? }
```

Padded URL-safe base64 halves and keys. `keys` (optional, root entries only) are the
root's further public keys for version 2 objects (section 2.1): a non-empty list,
each `alg` at most once, `ML-DSA-87` or `SLH-DSA-SHA2-192s` (not `Ed25519` or
`ML-DSA-65`, which are the halves), each key of its exact size. `keys` does not
enter `KID`. `keys` on an issuer entry, an empty list, an unknown or excluded
`alg`, a wrong size, an `alg` twice, an unknown member of a key, or one key under
two entries MUST reject the file as a whole. A verifier that predates `keys`
rejects a file containing it as a whole (unknown member); since an override
never falls back to the embedded set, such a file fails closed there. `kid` MUST equal `KID(pub)`. `role` absent means
`issuer` (files written before this document stay valid and mean what they meant).
Any other `role` value, an unknown member, an empty array, more than 2 roots in
one scope, a KID listed twice, or a key listed under two scopes or roles MUST be
rejected as a whole. A file with only root entries is valid: issuer keys then come
only from certificates.

Informative: a verifier that predates this document ignores `role` and would
treat a root entry as an issuer key. Roots never sign under `edgewire-grant`, so
this gives an old verifier no extra authority, only a key that never verifies.

Override precedence is unchanged (`client-api.md` section 7): explicit trust
bytes, then the `ADMRL_EDGEWIRE_TRUST` file if the variable is present (an empty
value, unreadable file or rejected file fails closed), then the embedded set. An
override replaces the embedded set entirely (roots and legacy entries).

## 6. Clocks

All validity checks use a skew of 30 s as `grant.md` section 3 rule 6. A device
without a trustworthy wall clock uses its effective time (the clock floor of the
LAN specification);
the `issued_at` of an accepted revocation list and the `server_time` of an
authenticated bundle MAY raise that floor; a wall clock reading MUST NOT.
Verifiers MUST NOT extend trust beyond `not_after` because their clock is unset.

## 7. Delivery

**Bundle.** `TrustBundle = { "root_kids": [tstr], "issuer_certs": [SignedObject],
"revocations": [SignedObject], "legacy": [TrustEntry], "server_time": int }`:
`issuer_certs` lists every currently valid certificate of every issuer key the
issuer may sign with (at most 32); `revocations` holds the latest list per scope
(at most one per scope); `legacy` is the pre-chain array of `control-plane.md`
section 4.6 (removed after section 8.3); `root_kids` is informative (a verifier
MAY warn when it holds none of them). The same structure is carried in JSON
(`GET /v1/edgewire/trust`, `control-plane.md` 4.6) and in CBOR (device
authentication responses, outside this document).

**In band.** Session open, renew and upgrade responses carry `issuer_cert` beside
`signed_grant` (`control-plane.md` section 4): the certificate of the key that
signed the grant, absent only when that key is a legacy entry without
certificate. A client MUST verify it (3.2) before verifying the grant; there is
no extra round trip. The certificate's `kid` MUST equal the grant's `kid`, and a
certificate that fails rules 1, 3 to 6 MUST fail the response. A certificate
whose envelope `kid` is not a root the verifier holds, or is a root of a scope
its context excludes, adds no trust and is otherwise ignored: the grant must
then verify through an entry the verifier already has (a legacy entry). This
keeps builds without roots, or without the newest root, working while the issuer
sends certificates (section 8.3 step 3). Other issuer objects (for example LAN credentials and device
certificates) carry or travel with their issuer certificate as their documents
specify.

**Issuer obligations.**

- The issuer MUST NOT sign any object whose `exp` exceeds the `exp` of the
  certificate (or legacy `not_after`) of the signing key; it MUST clamp or refuse.
- The issuer signs with the newest certified key whose certificate has been
  valid and published in bundles for at least 48 h (devices refresh daily) and
  whose remaining life covers the object; it continues to publish every
  certificate of a key that signed an object still valid.
- The issuer MUST publish a new certificate for a key at least 48 h before the
  previous certificate of that key expires.
- The issuer MUST stop signing with a revoked key at once and MUST serve the new
  revocation list within 1 h of the ceremony.

## 8. Migration and rotation

### 8.1 Root rotation

Add the new root as the second root entry in a client release; after that release
is the oldest supported, the old root signs nothing more and the next release
removes it. A compromised root is removed by an emergency release; it cannot be
revoked by a list.

### 8.2 From compiled-in issuer keys (no cutover)

Today's embedded keys (`standard` `caf357dec4f8ad36`, rescue `b839f7eea346fa81`)
become legacy entries with `not_after` = the retirement date R. During
migration the root also certifies these same keys, so the issuer sends
`issuer_cert` for grants they sign: new verifiers trust them by certificate, old
verifiers by embedding. The issuer keeps signing with the legacy keys until the
switch date S (no earlier than when the oldest supported client build contains
the roots). After S it signs with new certified keys only; builds without roots
then fail with `GRANT_INVALID` (unknown kid). R is at least S; after R new builds
drop the legacy entries.

### 8.3 Order

1. Specification and vectors (this document); verifier support in the reference
   SDK, platform and agent, with roots unset (behaviour unchanged).
2. Root ceremony; legacy keys certified; public roots approved and embedded:
   SDK (standard roots + legacy standard entry), CLI and agent (both scopes).
3. Issuer publishes bundles and in-band `issuer_cert`; still signs with legacy keys.
4. Agent, CLI and SDK releases with roots reach the supported floor.
5. S: issuer signs with new certified keys.
6. R: legacy entries removed from embedded sets and from `legacy` in bundles.

## 9. Security considerations

- **Root compromise.** An attacker can certify keys of that scope for every
  verifier embedding the root until a client release removes it. Mitigation:
  offline roots, ceremony log of every `serial`, the second root slot so service
  continues on the spare root right after the emergency release. This is the one
  failure that requires client updates.
- **Issuer compromise.** Revoke the KID (section 4). Online verifiers stop
  trusting it within one bundle refresh; an offline device trusts it until it
  reconnects or the certificate expires, at most `MAXCERT(scope)`. Objects signed
  by the key are bounded by its certificate `exp` (section 7).
- **Revocation rollback.** `seq` is monotonic and persisted; equal `seq` with
  different bytes is rejected; expired lists are not accepted; a later list never
  un-revokes. A verifier without state can be served an older unexpired list only
  by the authenticated issuer itself.
- **Stateless clients.** A client that persists nothing learns revocations only
  from lists it is served. An attacker holding a stolen issuer key who can also
  answer the client's control-plane calls simply omits the list, so for such a
  client the bound on a stolen issuer key is its certificate `exp`. Clients that
  can keep state SHOULD persist accepted lists (section 4.2).
- **Clock.** Certificates and lists are time-bounded; a device behind real time
  (powered off while offline) accepts an expired certificate for at most the lag,
  as for any other object. Forward-spoofed time causes denial only.
- **Scope separation.** Roots are per scope; certificate `scope` must equal the
  root's; customer contexts ignore `rescue` roots and certificates; grant rule 2
  compares the trust entry scope with the grant scope as before.
- **Role separation.** Domains differ per object; roots never verify grants;
  issuer keys never verify certificates or lists.

## 10. Root ceremony tool (informative shape)

A private tool `ewroot` (platform repository, never the public SDK) with
subcommands: `gen --scope S --out root.key` (new root; writes the private key
0600 with O_EXCL, prints only the public trust entry); `certify --root root.key
--issuer issuer.pub.json --nbf T --days N --serial K [--batch M --stride D]`
(prints SignedObject JSON); `revoke --root root.key --seq N --kid K... --days N`;
`inspect FILE` (decodes and verifies any object against a trust file). Private
material is never printed, logged or accepted on the command line; the root file
SHOULD be passphrase-encrypted and kept on offline media; every signed `serial`
and `seq` is appended to a ceremony log.

## 11. Test vectors (`vectors/trust.json`)

Generated by `go test ./spec -update` from fixed seeds; format as
`vectors/CASES.md`. Positive: issuer certificate (body CBOR, SHA-256, signed
message prefix, both signatures with ML-DSA as length + SHA-256, JSON form);
re-certification of the same key; revocation list with two entries; trust file
with root, legacy issuer and absent `role`. Negative (expected reject): certificate
signed by an issuer key; certificate under `edgewire-grant`; grant signed by a
root key; `rescue` certificate in a customer context; certificate `scope` not the
root's; `exp - nbf = MAXCERT + 1`; expired by 31 s; not yet valid by 31 s;
unknown body key; duplicate key; `kid != KID(pub)`; revoked kid; certificate kid
equal to a root kid; list with `seq` below stored; equal `seq` different bytes;
expired list; list naming a root; grant whose `exp` exceeds its certificate `exp`;
trust file with 3 roots in a scope, a KID twice, unknown `role`, empty array.
Regression: the SHA-256 of every existing vector file is unchanged.

### 11.1 Version 2 (`vectors/trust_v2.json`)

Same file shape and case format as `vectors/trust.json`. `keys.root_pq` is a root
with `keys` (`mldsa87_seed` and `slhdsa_sha2_192s_pub`; the SLH-DSA key was made
with OpenSSL and its private half deleted, so its signatures are frozen);
`keys.root` is the `trust.json` root. `trust` holds both roots. Positive: version 2
certificate under `root_pq` (four signatures), version 2 certificate under a root
without `keys` (Ed25519 and ML-DSA-65), version 2 revocation list under
`root_pq`, version 1 certificate under a root without `keys`, trust file with
`keys` on a root. Negative: version 1 certificate under `root_pq`; version 2
without the SLH-DSA, ML-DSA-87 or ML-DSA-65 signature; one SLH-DSA bit flipped;
Ed25519 only under a root without `keys`; signatures naming another `kid`; list
without the SLH-DSA signature; both versions in one object, 17 signatures, over
64 KiB (`malformed`); trust files with `keys` on an issuer, an unknown `alg`,
`ML-DSA-65` in `keys`, a wrong key size, an `alg` twice, an empty `keys`. Positive
objects carry `detail` (body CBOR, signed message prefix, length and SHA-256 of
each signature, envelope CBOR length and SHA-256, the envelope CBOR in hex when at
most 8 KiB, JSON form). Regenerate with
`go test ./spec -run TestTrustV2Vectors -update-v2 -openssl <OpenSSL 3.5+>`.

File shape: `keys` (seeds and KIDs of every key used), `trust` (the trust file
every chain case runs against: two `standard` roots and one `rescue` root),
`domains` (hex), and `cases`. A case has `kind` (`cert`, `list`, `grant`,
`trust_file`), `context` (scopes the verifier accepts; absent = all), `now`,
optional `prior` objects to apply first (in order), the object under test
(`object` as SignedObject JSON, `signed_grant`, or `trust_file`), `expect`
(`ok`/`reject`) and for rejections a `reason` naming the failed rule
(`unknown_signer`, `signature`, `scope_excluded`, `bounds`, `expired`,
`not_yet_valid`, `malformed`, `revoked`, `root_kid`, `rollback`, `root_misuse`,
`grant_invalid`, `grant_unknown`, `trust_file`). Positive objects carry `detail`
(body CBOR hex, length, SHA-256, signed message prefix, Ed25519 signature,
ML-DSA-65 length and SHA-256, envelope CBOR SHA-256, JSON form).
