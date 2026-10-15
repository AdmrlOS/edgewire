# Metering and pricing boundary (draft)

This is an integration contract for the library and the current device/ingestor
source, not a published tariff or proof of a deployed billing system. Routing
telemetry exists; complete usage-to-invoice billing is not established.

## What the byte counters measure

`server.Accept` wraps the selected packet path as
`NewMeter(NewRate(switch, limits.mbps))` and passes it to QUIC. `path.MeterConn`
adds the positive byte count returned by each `ReadFrom` and `WriteTo`, split by
path kind and direction. These are QUIC packet bytes at the PacketConn boundary,
not application payload bytes and not full network-interface or provider bytes.

- QUIC headers, encryption, handshake/control traffic, ACKs and retransmission
  packets crossing this boundary contribute. The meter starts before client
  authentication completes, so failed accepts can also produce usage.
- IP/UDP/link headers, ICE/STUN checks, TURN encapsulation and allocation/control
  traffic, outer TCP/TLS framing, and messaging transport framing are outside
  this meter. It does not sum both legs of a relay.
- The meter is above the ingress rate limiter: packets dropped there for
  exceeding the budget do not reach the receive counter. Failed writes returning
  zero are not counted. Neither counter proves delivery of application data.
- Flow FEC data headers and emitted parity travel inside QUIC and therefore
  contribute to packet bytes. Locally reconstructed data is not another received
  packet. Scheduler-dropped data/parity that never reaches this boundary does
  not contribute. FEC statistics are separate from the usage record; no separate
  parity price or FEC-overhead field is implemented here.
- `tx` means device to client and `rx` means client to device for the device's
  records. Client-side `Stats` use the client's viewpoint; do not add both
  endpoints' totals as if they were distinct traffic.

## Routing classification

| `kind` | Current meaning |
| --- | --- |
| `direct` | ICE selected a pair not identified as relayed. |
| `relay_udp` | Either candidate is relay, or a remote peer/server-reflexive candidate matches a known TURN server IP. |
| `relay_tls` | A relayed pair whose **local** relay candidate reports `tcp`, `tls` or `dtls`. This is not proof of TLS on both relay legs. |
| `nats` | QUIC packets use the messaging packet fallback instead of ICE. Signalling alone does not make an ICE session this kind. |

Counters are attributed using the path kind read after the underlying I/O
returns. Changes normally split totals by kind, but attribution is not an atomic
packet/path snapshot across a concurrent switch. Relay labels describe the
endpoint's classifier, not independently measured cloud egress.

The backend's standard application grants require organisation entitlement;
TURN is gated by `relay`. The packet fallback is currently granted for internal
organisations or rescue scope, not all customer application sessions. A client
still connects to the signalling fabric when using a direct path.

## Usage records and delivery

`meter.Start` reads cumulative per-kind/direction counters and emits **deltas**
every 60 seconds by default. Sequence numbers start at zero per emitter/session,
increase for each record, and `Stop` emits a final record even with no bytes.
Windows use Unix seconds. `sid`, `org` and `dev` originate from the accepted
grant. Records contain `bytes: [{kind, dir, n}]`, not a price or invoice amount.

The device passes its identity key to the emitter. `sig` contains hybrid
Ed25519 + ML-DSA-65 signatures over `edgewire-usage-v1` followed by deterministic
CBOR of the original record without `sig`. JSON transports signature halves as
standard base64. Library `meter.Verify` checks both halves and rejects unsigned
records; the generic emitter permits a nil key, and signing errors do not stop
emission.

The initram usage publisher serializes JSON to its state directory's `usage`
spool before asynchronously publishing to `edge.<dev>.ew.usage`. It preserves
those JSON bytes on replay, uses `Nats-Msg-Id: <sid>:<seq>`, and deletes a queued
record only after a JetStream publish acknowledgement. It replays on startup,
on new records and every 20 seconds, stopping a replay at the first send failure.
The spool is bounded at 2,000 records and drops the oldest on overflow; disk
write failures and unreadable spool records can also lose usage. Atomic rename
is used, but this spool does not fsync the file/directory. This is not an
unbounded, lossless, exactly-once guarantee.

## Ingested ledger versus verified ledger

The configured ingestor binds to the `EW_USAGE` stream/durable consumer and:

1. Validates record shape and requires `dev` to match the authenticated publish
   subject; the device messaging role must restrict publishing to its own ID.
2. Ignores the record's `org` claim and resolves organisation from the device's
   current host record through `edgewire_usage_hosts`. Unknown devices and
   malformed records are dropped/counted; lookup failures are retried/rejected.
3. Upserts `edgewire_usage` using `(dev, sid, seq)` and `$setOnInsert`, with a
   required unique index and majority write concern. The first row wins;
   sequence continuity, missing windows and final-record arrival are not enforced.
4. Increments `edgewire_bytes_total{org,path_kind,dir}` after ledger storage.
   Redelivery can increment this analytics counter again; it is not the
   deduplicated billing source. Unknown kinds/directions normalize to `other`.

**This pipeline does not cryptographically verify signatures.** It validates
signature encoding/length, stores the halves, and also accepts unsigned records
(counting `edgewire_usage_unsigned_total`). A signature-shaped row is not a
verified row. The library comment about an ingestor rejecting signing failures
must not be read as implemented enforcement.

A future verifier must preserve/recover the original signed fields, including
the original `org` and unnormalized byte entries: the current ledger substitutes
the resolved organisation and normalizes entries. Storing signature halves alone
does not guarantee that the signed message can be reconstructed from that row.
Organisation reassignment before replay also means ingestion attribution is the
current host organisation, not necessarily the grant's original organisation.

## Pricing and invoice gaps

Backend billing profiles contain `enabled`, `relay`, `included_relay_gb` and
session/stream/rate caps. The source implements entitlement reads/updates and
uses them when minting grants. `included_relay_gb` is stored/validated, but that
alone does not deduct an allowance or charge overage.

The inspected backend has no `edgewire_usage` consumer in its invoice path and
no EdgeWire entry in its metered-product catalogue. No implemented mapping was
found from `direct`, `relay_udp`, `relay_tls` or `nats` to invoice line items.
Consequently these contracts do **not** establish:

- per-path rates, whether direct traffic is free, or who pays for fallback;
- whether relay billing sums device `tx + rx`, only egress, or provider bytes;
- GB versus GiB, rounding, monthly allowance allocation or reconciliation;
- verified-record enforcement, loss/gap reconciliation or invoice adjustments;
- a generated invoice matching a measured session.

These decisions and a tested ledger-to-invoice integration are required before
claiming routing-aware billing is complete. No live entitlement, device, stream,
ledger or invoice changes are part of this draft.

## Source map

- Library: `path/meter.go`, `path/rate.go`, `path/ice.go`, `server/server.go`,
  `meter/meter.go`, and `session/` flow/FEC implementation.
- Device integration: `admiral-init/internal/edgewire/usage.go` and `listener.go`.
- Pipeline: `admiral-k8s-config/infrastructure/base/edgewire-usage-ingestor/helm-release.yaml`.
- Backend: `src/domain/billing/edgewire_settings.go`, `src/domain/billing/metered.go`,
  `src/services/sshaccessservice/edgewire.go`, and
  `src/services/billingservice/metered_invoice.go`.
