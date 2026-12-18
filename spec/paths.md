# Paths, signalling and failover

Normative except where marked Informative. Measured reference values come from
the vnet failover harness of the reference implementation (see
`docs/fast-failover.md`); the measured baseline is an earlier experiment without
the failover mechanisms. Method and limits are in section 11.1. Where a value was not measured, the text says so. Citations of
"RESULTS" below are to the experiment's raw tables.

## 1. Scope and path order

Customer sessions use QUIC over an ICE-selected path. The permitted paths, in
order of preference:

1. **Direct**: ICE UDP between host / server-reflexive candidates.
2. **RelayUDP**: TURN over UDP (RFC 8656).
3. **RelayTLS**: TURN over TLS on TCP (`turns:`).

There is no packet relay over the signalling transport for customer sessions.
Customer grants carry no NATS packet path (`paths` has only `relay`) (`grant.md`), and a customer
implementation MUST ignore `pkt` signalling frames. (The `pkt` frame and the
NATS path belong to the internal rescue application and are not specified.)

Relays are available only when the grant's `paths.relay` is true and
`ice_servers` contains TURN entries. Without them a failure to find a direct path
is `NO_PATH` (with a hint that relay is not part of the entitlement).

## 2. ICE profile

- RFC 8445 / 8839 with trickle (RFC 8838). Client is **controlling**, device
  **controlled**. Regular nomination.
- Network types udp4 and udp6; TURN over UDP and TLS/TCP as allowed above.
  Gathering is concurrent for host, server-reflexive and relay candidates; a
  client MUST NOT delay trickling host candidates to wait for relay allocation.
- Gathering MUST re-read the machine's interface addresses on every
  gather, including every restart (section 6).
- Interface filter (RECOMMENDED defaults): exclude loopback (unless testing),
  container bridges (`docker*`, `veth*`, `br-*`, `cni*`, `flannel*`), VPN and
  overlay interfaces (`wg*`, `tailscale*`, and on platforms that name them
  generically, any interface with CGNAT 100.64.0.0/10 addresses), link-local.
- Candidate acceptance from the peer (untrusted signalling): at most 32 remote
  candidates per generation; a candidate line at most 512 bytes; ufrag and pwd at
  most 256 bytes; address MUST be a literal IP and MUST NOT be loopback,
  link-local (including 169.254.0.0/16), multicast or unspecified; RFC 1918, ULA
  and CGNAT addresses are accepted only if the local side gathered a private host
  candidate (or has a private address on a local interface) or the application
  enabled private peers.
- Pair classification: a pair is **RelayUDP** / **RelayTLS** if either selected
  candidate is a relay candidate, or the remote candidate is a peer-reflexive or
  server-reflexive candidate whose address is one of the TURN servers named in the
  grant. Otherwise **Direct**.
- Liveness (consent and keepalive) per section 7.
- An established session MUST NOT let the ICE agent enter a terminal failed state:
  that state discards every candidate and the checklist, and customer sessions
  have no packet fallback that could use it. Recovery continues until the QUIC
  idle timeout (section 6.3).

## 3. Path policy (client)

A client SHOULD offer the application one of: *auto* (default), *direct only*,
*relay only*. Direct only: the session MUST fail (`NO_PATH`) if the first selected
pair is relayed, and MUST be ended before any application data is sent over a
relayed pair if the pair becomes relayed later (the Auth message itself must not
travel over a relay in this mode, so the client MUST judge the pair before
starting the QUIC handshake). Relay only: the client MUST NOT use host/srflx
candidates of the device. In *auto* the client prefers Direct; after a restart
the path layer uses whichever pair becomes valid first (section 6.2) and MUST
promote back to Direct when a Direct pair is nominated (a change only costs a
path-change event). In *auto* the client MUST also keep probing for a better
pair while one is not in use, and move to it without an ICE restart
(section 3.1).

### 3.1 Direct-path upgrade (auto policy)

Pair classes, best first: **host** (both candidates host, typically a LAN),
**direct** (any other Direct pair: server- or peer-reflexive), **relay**
(RelayUDP / RelayTLS by the classification of section 2). Plain ICE stops
checking other pairs once one is selected, so a session that started relayed
(direct UDP blocked at setup, or the relay pair won the race) would otherwise
stay relayed until the next restart.

1. While the selected pair of the current generation is not of class host and
   the policy is *auto*, the controlling agent (the client) MUST periodically
   send a connectivity check carrying USE-CANDIDATE and a NOMINATION attribute
   (draft-thatcher-ice-renomination; type 0xC001, value strictly increasing for
   the agent's lifetime) on the pairs of a strictly better class, best class
   first and within a class by ICE pair priority, one pair at a time, at most
   8 pairs per sweep. It waits for each answer for twice the selected pair's
   RTT, at least 200 ms and at most 1 s. Relay pairs are never probed. Pairs
   whose checks failed during setup are included: a block may have lifted.
2. When a probe is answered the controlling agent selects that pair at once
   and reports one path change for it. The controlled agent (the device) MUST
   select a pair that carries a NOMINATION value higher than any it has
   accepted in the generation, once the pair is valid for it, even if the pair
   has a lower ICE priority than the selected one ("last nomination wins").
   Without a NOMINATION attribute, standard nomination rules apply unchanged.
3. Within a generation the controlling agent MUST NOT move to a worse class.
   If a late answer to an earlier probe moves it to one, it MUST renominate
   the better pair once. After a sweep that changed the selected pair while
   an earlier probe of the same sweep may still be answered, and after a sweep
   that changed nothing although the peer sent checks on a probed pair (it may
   have switched on the request alone), it MUST renominate the selected pair
   once, so the controlled agent's last nomination is the pair both send on.
4. Schedule: the first sweep 3 s after the generation's first pair is
   selected, then every 3 s for 60 s, then the gap doubles up to 30 s while
   nothing better answers. The schedule MUST restart, with an immediate
   sweep, after an upgrade that did not reach class host, an interface change
   (the trigger T1 watcher reports one, whether or not T1 fires) and a remote
   candidate that adds a better pair after selection; a new generation
   restarts it with the 3 s delay. On class host nothing is probed.
5. A switch is not a restart: the generation, credentials, remote-restart
   limits (section 4.1) and the liveness timers of section 7 are unchanged; the
   silence detector follows the newly selected pair. Each class change is one
   path-changed event (section 10) with reason `direct upgrade`; a
   renomination that selects the pair already in use is not a change. The
   sender SHOULD send the kick of section 9 once after an upgrade.
6. Usage and wire counters attribute every byte to the class of the pair in
   use when it crossed the path (`wire.md` section 11), so the route changes at
   the switch.
7. *Relay only* and *direct only* never probe: relay only cannot leave the
   relay, and direct only keeps its setup-time pair class.

Interoperability: the controlled side needs no new behaviour beyond rule 2,
which pion/ice v4.4.7 implements unconditionally (its controlled selector
accepts the NOMINATION attribute without configuration). A controlling agent
without this section never probes; the session stays on its setup pair until a
restart, as before. Probes to a peer that does not answer cost only the bytes
below.

Cost: one probe is one STUN Binding request (124 bytes of UDP payload with
USE-CANDIDATE, NOMINATION, ICE-CONTROLLING, PRIORITY, MESSAGE-INTEGRITY and
FINGERPRINT; measured in section 11.1) per better pair per sweep, plus its
response when one arrives. With P better pairs and no direct path ever working,
the schedule sends at most 20 sweeps in the first minute and at most 2 per
minute after about 4 minutes, so at most 20 P and then 2 P requests per minute
(P is at most 8). On class host the cost is zero.

## 4. Signalling frames

Signalling is an untrusted, authenticated-to-the-session message channel with two
directions (`control-plane.md` section 7). Each message is one CBOR map:

```
{ "t": "cand"|"restart"|"eof", "g": uint, "cand": tstr, "ufrag": tstr, "pwd": tstr }
```

(`pkt` is internal and ignored.) `g` is the ICE generation, omitted when 0.

- `restart{g, ufrag, pwd}`: ICE credentials of the sender for generation `g`. Both
  sides send one at generation 0.
- `cand{g, cand}`: one trickled candidate (SDP candidate line). Dropped if `g` is not
  the current generation.
- `eof{g}`: end of candidates for `g`.
- Either side MAY start a new generation (section 6): the client for its own
  address change or silence, the device likewise. There is no separate request
  message; a device-side change simply sends `restart` for `cur + 1`.
- The device replays its candidates when it first learns the client's credentials
  (early trickle can precede the subscription).
- Each side MUST keep generation state: `cur`, its own credentials for `cur`, the
  peer's credentials for `cur` (if received), and the time of the last accepted
  remote restart.

### 4.1 Generation rules (glare-safe)

1. A side that decides to restart (section 6) moves to `cur + 1` at once,
   generates fresh credentials for that generation, and sends `restart`. Role does
   not matter: the controlling and the controlled side may both initiate.
2. On `restart{g}` from the peer:
   - `g == cur + 1`: the side has not restarted for `g` itself. Accept (subject to
     rule 3), move to `g`, record the peer's credentials, start a new ICE agent
     generation and answer with its own `restart{g}`.
   - `g == cur` and the side already restarted to `g` itself (glare: both sides
     detected a change): record the peer's credentials for `g` and do NOT restart
     again; it MUST resend its own `restart{g}` unconditionally once. A frame for
     the generation a side is already on only sets the peer's
     credentials; it never starts a restart.
   - `g == cur` with credentials equal to those already recorded: idempotent;
     resend the own `restart{g}` and change nothing else.
   - `g == cur` with different credentials than recorded, `g < cur`: ignore.
   - `g > cur + 1`: ignore in the measured configuration. A receiver MAY accept any
     `g` in `(cur, cur + 8]` and jump to it; this is not measured (open question).
3. A receiver accepts at most one new remote restart (the `g == cur + 1` case) per
   1 s and SHOULD accept at most 5 per 30 s; excess frames are dropped without
   state change. (Baseline value was 5 s; 1 s is the value used in all measured
   fast-failover runs. The lowest safe interval was not determined.) Frames that
   only set peer credentials or repeat a recorded generation do not count.
4. A sender MUST NOT skip a generation and MUST resend an unanswered restart with
   the SAME credentials (never start another generation, never mint new
   credentials, for a restart that has not been answered). SHOULD resend every
   1 s for the first 3 attempts, then every 3 s. A client MUST also resend whenever
   signalling reconnects, because the earlier frame may have been lost. Rationale
   (measured): re-restarting on each retry turned an 18 s signalling outage into
   a 31.7 s interruption; reusing the credentials gave 18.2 s (RESULTS, scenario h).
5. Credentials of the previous generation are discarded 2 s after the new
   generation produces a valid pair, or immediately on the next restart. An
   implementation whose ICE agent cannot hold two credential sets MAY discard
   the previous credentials at the restart.

## 5. Signalling availability

Signalling is needed for recovery. A side MUST keep the signalling connection
healthy: reconnect automatically, resubscribe, and re-authenticate with the
current signalling credential (`control-plane.md` section 7.3). On a detected
local network change (trigger T1) the side MUST drop and re-establish the
signalling connection immediately rather than wait for the transport timeout.
Signalling latency adds directly to the interruption (the measured runs used 75 ms
one way, in memory; real NATS round trips are not measured).

## 6. Failover behaviour

### 6.1 Triggers

A path-recovery cycle starts, on either side, on the first of:

| Id | Trigger | Detector | Applies to |
|---|---|---|---|
| T1 | own selected local address gone | poll the interface address set every <= 250 ms (OS notification MAY accelerate), coalesce events for 100 ms; fire only when the local address of the selected pair is no longer present; an address that is merely added MUST NOT fire | client, device |
| T2 | silence | no packet (consent, STUN or QUIC) received on the selected pair for the adaptive threshold within the signed min/max bounds (section 7.1) | client, device |

Only addresses on UP interfaces count as present for T1; a down interface with
its IP still configured is a loss of the selected base. Track its return even
while a restart has temporarily cleared the selected pair (section 6.3).

T1 is evidence; T2 is the fallback for changes not visible locally (peer behind a
NAT or WAN that switched). A restart discards the selected pair, so a restart on
mere loss has a cost; the thresholds of section 7.1 are the measured trade-off.

### 6.2 Actions

On a trigger the detecting side MUST, without waiting for any timer other than
the T1 coalescing and the restart grace of section 7.1:

1. Re-read local interface addresses and start generation `cur + 1` with new
   ufrag/pwd; send `restart` immediately (section 4.1).
2. Trickle candidates as they are gathered; the restart frame MUST NOT wait for
   gathering to finish (host candidates first, then srflx, then relay).
3. Re-establish the signalling connection if the trigger was T1 (section 5).
4. Keep sending connectivity checks for at least 3 s after a restart, through a
   dead path, before giving up on that generation (the measured setting is a
   50 ms check interval with 60 requests per candidate pair). A shorter budget made
   a restart during a short outage give up after 350 ms.
5. Resume application data on the first VALID pair; do not wait for nomination
   (measured: nomination lags the first valid pair by about 0 s for host pairs and
   about 2 s for relay pairs).
6. On the first valid pair of the new generation, kick QUIC (section 9).
7. Emit a path-change event (section 10).

The peer, on receiving the restart, follows section 4.1 and MUST gather anew with
its current addresses. When the peer's own addresses also changed it is already
restarting (glare) and the generations converge without a second round.

### 6.3 Termination

Recovery continues until a path is valid or the QUIC idle timeout closes the
session (`NO_PATH`). The retry cadence of section 4.1 rule 4 applies to unanswered
restarts. An answered generation without a valid pair MUST be replaced 4 s after
its answer (3 s of checks plus 1 s), unless local T1 evidence allows immediate
recovery: when the previously missing selected base address becomes usable again
(including link up with the same configured address), the side MUST immediately
regather and resume checks on that interface. An unanswered generation MUST still
be replayed with its existing credentials; once answered, regather without the
4 s delay. The Go reference refreshes sockets and checks with the SAME generation
and credentials, retaining accepted remote candidates, so reconnect does not race
the remote-restart rate limit. Re-establish signalling on this restoration edge
as well. Unrelated address additions MUST NOT trigger this action. The overall outage
bound is `max_idle_ms` of the preset (30 s default); implementations SHOULD ensure
at least 5 s of that remains for the last attempt.

## 7. Liveness and timers

### 7.1 Liveness profiles

The session's liveness parameters are set at open and carried in the signed grant
(`grant.md` section 1.1, key `liveness`), so both sides know them before ICE
starts. Each side applies them to its own ICE agent unilaterally; no further
negotiation takes place. Measured: each side detects silence on its own, so a
mismatch between the peers is harmless but the side with the slower profile detects
a silent peer later.

| Parameter | Meaning | Fast (default) | Economy | Allowed range |
|---|---|---|---|---|
| `ice_keepalive_ms` | interval of consent / keepalive checks on the selected pair when idle | 500 | 2000 | 250..5000 |
| `ice_disconnected_min_ms` | minimum silence threshold for T2 | 1500 | 5000 | `2 x ice_keepalive_ms` .. 15000 |
| `ice_disconnected_max_ms` | maximum adaptive silence threshold for T2 | 4000 | 15000 | min .. 15000 |
| `restart_grace_ms` | delay between the first sign of trouble (T2) and the restart | 250 | 1000 | 0..2000 |

Further constraint: `ice_disconnected_max_ms + restart_grace_ms` MUST NOT exceed `max_idle_ms / 2`.
Fast and Economy are the only combinations measured; other values inside the range
are permitted but their effect is not measured. Economy uses the measured baseline timers.
T1 does not wait for `restart_grace_ms`.

(The `ice_` prefix distinguishes these from the QUIC keep-alive of `wire.md` section 2.3, which is unrelated.)

The profile names are client-API sugar; the grant always carries the three numbers.
The issuer MAY clamp a request to Economy or to the range by policy (for example
for a device on a metered link); the grant is authoritative and the client MUST use
the values it holds.

### 7.2 Other timers

| Timer | Value | Basis |
|---|---|---|
| T1 interface poll | <= 250 ms; coalescing 100 ms | measured (31 us and 224 allocations per poll, zero packets) |
| Connectivity-check interval during a restarted generation | 50 ms, at least 3 s of checks (section 6.2 rule 4) | measured |
| Remote restart accept interval | 1 s (baseline 5 s) | used in all measured runs |
| Restart resend | 1 s x3 then 3 s; also on signalling reconnect | cadence not measured separately |
| Initial ICE wait before declaring `NO_PATH` | 15 s | unchanged, not measured |
| Gather wait before the first restart frame | 0 (trickle) | included in the measured end-to-end times |
| Signalling reconnect | first retry after 200 ms, backoff to 2 s (`control-plane.md` 7.3) | not measured (signalling was in memory) |
| Previous-generation credential lifetime | 2 s after a valid pair | not measured |
| QUIC kick after a valid pair | one datagram, no repeat (section 9) | measured |

### 7.3 Idle cost

Keepalives are sent only while the selected pair is otherwise idle (any QUIC
traffic refreshes the silence timers). Idle cost per session, both directions, with
a relay available; measured on the vnet LAN (RESULTS, Overhead):

| Profile | keepalive | packets/s | bytes/s | MB/day | Source |
|---|---|---|---|---|---|
| Economy | 2 s | 2.2 | 181 | 16 | measured |
| Fast | 500 ms | 8.2 | 709 | 61 | measured |
| (custom) | 1 s | | about 360 | about 31 | estimate: MB/day ~ 30.7 / keepalive in seconds |
| (custom) | 250 ms | | about 1400 | about 123 | estimate, same model |
| (custom) | 5 s | | about 72 | about 6 | estimate, same model |

These bytes are protocol overhead and are not part of the metered usage
(`wire.md` section 11). They matter on metered links, radios and battery. CPU delta
of Fast was within measurement noise (+0.5 ms/s including the simulator).

Steady-state shortening below the Fast profile MUST NOT be configured without
measuring its byte cost.

## 8. Standby relay (rejected; not part of this specification)

A warm second relay-only ICE agent per session was prototyped and measured. It is
NOT specified and implementations MUST NOT assume it:

- A TURN allocation is bound to the allocating host's 5-tuple and the TURN stack
  has no address mobility, so the standby dies with the host address on every
  client or device address change. Measured: with a standby, client and device
  address change with a TURN candidate stayed at the baseline 7.74 s (RESULTS
  tables (c), (f), row S); only a path cut with the direct path alone dying
  improved, by about 0.5 s over Fast liveness (1.54 s against 1.88 s).
- Idle cost about 4x on top of Fast: 249 MB/day per idle session against 61 MB/day,
  mostly relay egress, plus one more TURN allocation per session.
- It needs a wire change (an agent id in signalling frames).

## 9. QUIC after a path change (kick)

The QUIC stack sees one fixed virtual remote address and therefore receives no
indication of a path change. With a continuously busy application every write is
itself a probe, but a quiet application waits for the next backed-off probe timer
(measured: up to 4.1 s after a 10 s outage, up to 3.5 s after 18 s).

When the path layer reports the first valid pair of a new generation, the sender
MUST immediately send one ack-eliciting datagram on it: a DATAGRAM frame whose
payload is the single byte `00` (flow id 0, `wire.md` section 8.2). The peer drops
it. The acknowledgement lets the stack declare earlier packets lost and retransmit
without waiting for its probe timeout. The kick is not repeated. Measured: quiet-app
interruption after a client address change 0.32 s with the kick, 0.66 s with the
interface watch but no kick, 9.0 s for the baseline (RESULTS, quiet app); after a
10 s signalling outage 10.0 s with the kick against 14.9 s without.
An implementation MAY reset its own probe backoff instead, but MUST NOT rely on
QUIC connection migration or PATH_CHALLENGE.

## 10. Events (Informative)

Clients SHOULD surface: `path-changed{kind, local type, remote type, rtt}`,
`degraded{reason}` (relay in use, recovery in progress), `recovered`, `lost`.
A path change produced by the upgrade of section 3.1 carries the reason
`direct upgrade` and the same generation as the pair it replaces.

## 11. Failover targets and measurements

Targets are normative SHOULDs. The reference columns are the measured medians of
the reference implementation (client and device interface watch, glare-safe
device-initiated restart, Fast grant liveness, kick), 5 runs each. "Interruption" = the
longest silence on an echoed stream (20 ms traffic) that ends after the event, i.e.
the time until data flows again. This receive-gap metric and link-DOWN-to-data
remain informative diagnostics, not the start of the local-change target.

For locally detected changes (including same-address link bounces), measure
recovery from **local address usable again**: the earliest instant an endpoint
can use the replacement/restored address for signalling and connectivity checks,
with interface UP, an eligible address and a usable route. Do not start at the
link-UP command, nor defer the start until the watcher notices it. Recovery ends
at the first successful application delivery on the recovered path. The <1 s
local-change target includes watch, signalling, ICE and QUIC recovery, but excludes
time in which the OS has not made an address usable. Report address-readiness,
first-valid-pair, selected-pair and application-delivery timestamps separately;
nomination is not evidence of the first valid pair. Use endpoint-local monotonic
intervals or state clock synchronization uncertainty for cross-host intervals.

Live VM evidence observed 0.13–1.45 s between UP and signalling reconnect, then
roughly 0.1–0.3 s to selection. Address readiness was not separately instrumented,
so those historical runs cannot be relabelled passes under this definition.
Silence-only/blackhole targets retain their existing event/outage origins.

| Scenario | Target (SHOULD, median) | Reference: zero-latency LAN | Reference: 40 ms RTT, 150 ms signalling RTT |
|---|---|---|---|
| Client address change, detected locally | < 1 s | 0.33 s | 0.40 s |
| Device address change, device watch present | < 1 s | 0.32 s | 0.42 s (0.69 s with a TURN candidate) |
| Change not visible locally (peer NAT or WAN switch), found by silence | < 3 s | 1.82 s | 2.31 s |
| Direct path cut, relay reachable | < 3 s | 1.84 s | 2.52 s |
| Blackhole without address change (3 s / 6 s) | not worse than outage + 0.2 s at 0 ms RTT; outage + 0.4 s at 40 ms RTT | 3.03 s / 6.02 s | 3.12 s / 6.36 s |
| Quiet application after a client address change | < 1 s | 0.32 s | 0.45 s |
| Quiet application after a signalling outage of 10 s | the outage duration plus 0.2 s | 10.00 s | 10.32 s |
| Both addresses change at once | < 5 s | 0.32 s | 0.38 s |
| Lossy but alive path (10% loss) | no restart | no restart, worst gap 0.32 s | no restart |
| Outage longer than `max_idle_ms` - 5 s | session closed `NO_PATH` | | |
| Relayed session, direct path becomes usable (section 3.1) | within the next sweep: < 4 s while the schedule is at 3 s, < 31 s at the 30 s ceiling | see 11.1 | see 11.1 |

Under the Economy profile the locally detected rows are unchanged (T1 does not use
the liveness timers: 0.32 s / 0.40 s). Silence-only rows with Economy were
measured at 7.57 s / 7.51 s (silent death) and 7.58 s / 7.74 s (direct path cut),
as expected near the measured baseline (5 s disconnected + 1 s grace + restart).
With T1 disabled and Fast liveness (silence the only detector) a client address
change takes 1.82 s / 2.26 s and a quiet application after it 1.32 s / 2.31 s.

### 11.1 Measured values

Source: the vnet failover measurement on the reference layout,
`docs/fast-failover.md` (method, full tables, defects found, limits). The baseline
column is the baseline implementation as measured in the experiment (RESULTS).
Real clock, real QUIC and ICE stacks, in-memory signalling, medians of 5 runs;
"realistic" = 20 ms one way on the LAN and 75 ms one way on signalling. The numbers are
simulated-network results; live validation has not been done.

| Metric | Measured baseline | Fast profile + mechanisms | Fast, realistic latency |
|---|---|---|---|
| client address change interruption | 7.78 s | 0.33 s | 0.40 s |
| device address change interruption | 7.74 s | 0.32 s | 0.42 s |
| client address change, TURN candidate available | 7.74 s | 0.32 s | 0.44 s |
| device address change, TURN candidate | 7.74 s | 0.32 s | 0.69 s |
| change not visible locally (silent death) | 7.7 s | 1.82 s | 2.31 s |
| direct path cut, relay up | 7.74 s | 1.84 s | 2.52 s |
| 3 s blackhole | 3.02 s | 3.03 s | 3.12 s |
| 6 s blackhole | 6.02 s | 6.02 s | 6.36 s |
| both addresses change at once | not measured | 0.32 s | 0.38 s |
| 10% loss, path alive, 20 s (worst gap; restarts per side) | not measured | 0.32 s; 0 | 0.32 s; 0 |
| client change, signalling down 10 s (busy / quiet app) | 10.02 s / 14.88 s | 10.01 s / 10.00 s | 10.28 s / 10.32 s |
| client change, signalling down 18 s | 31.65 s | 18.41 s | 18.28 s |
| quiet app, client change | 9.00 s | 0.32 s | 0.45 s |
| restart accept interval, safe minimum | 5 s (baseline value) | 1 s used; minimum not determined | |
| restarts caused by a 3 s / 6 s blackhole (Fast), per side | 0 / 0 | 1 / 2 | 1 / 2 |
| idle cost per session | 16 MB/day | 61 MB/day | |

Notes. A restart caused by a blackhole costs nothing in interruption (no traffic is
flowing) provided the restarted agent keeps probing (section 6.2 rule 4), the
retry reuses credentials (section 4.1 rule 4) and an answered generation without a
valid pair is replaced 4 s after its answer arrived (3 s of checks plus 1 s; a
6 s retry took 7.8 s for the 6 s blackhole, and timing it from the start of the
generation instead of the answer added a spurious restart and about 1.2 s to
a signalling outage at 40 ms RTT). The 6 s blackhole at 40 ms RTT is within the
outage + 0.4 s allowance: the restart under way when the path returns needs a
signalling round trip and one ICE and one QUIC round trip. Previous-generation
credentials are discarded at the restart (pion cannot keep them, see
`docs/fast-failover.md`), as permitted by section 4.1 rule 5.
Not measured: a simulated NAT rebinding (represented only by silence), address
additions (ignored by design and covered by a unit test), real NATS signalling
latency, TURN over TLS recovery, the receiver acceptance of `g > cur + 1`, and the
20-run CI statistics of 11.2 (5 runs here).

Direct-path upgrade (section 3.1; `internal/path` `TestDirectUpgradeMeasure`,
vnet LAN with a TURN server, direct client-device UDP dropped until the
unblock, 50 pps of application data each way, production schedule, 20 runs per
cell with the unblock spread uniformly over one probe interval). Time is from
lifting the block to both agents having selected the host-host pair; no run
restarted ICE:

| Cell | median | p95 | max |
|---|---|---|---|
| unblock 5-8 s after selection (3 s sweeps), 0 ms | 0.73 s | 2.10 s | 3.16 s |
| unblock 5-8 s after selection, 40 ms RTT | 0.94 s | 3.12 s | 3.26 s |
| unblock 300-330 s after selection (30 s sweeps), 0 ms | 14.4 s | 28.1 s | 29.5 s |

Probe traffic on a network where only the relay works (4 better pairs; STUN
requests counted on the wire): 60 requests / 7440 bytes in the first minute,
16 / 1984 in the second, then 8 / 992 bytes per minute (2 sweeps), with no path
change and no restart. With a host-host pair selected nothing is sent.

### 11.2 Conformance test method

Liveness bounds MUST remain signed and immutable over grant successors. Each
endpoint MUST choose its silence threshold within `[min,max]`; setting min=max
pins an explicit override. Clean links use min, preserving section 11 clean-link
targets. Lossy-link silent-death detection is bounded by max+restart_grace_ms
(plus at most one 50 ms detection tick); recovery adds signalling and checks.

The reference adaptation rule is `clamp(ceil(log(1e-4)/log(p))*keepalive,min,max)`
for 0<p<1, min for p=0 and max for p=1. Estimate inbound p from the last 32
completed inter-arrival gaps of packets on the selected pair (STUN, consent or
QUIC): a gap g contributes `max(0,floor(g/keepalive)-1)` missing opportunities
and one success. If any missing opportunity remains in the window, floor p at
0.18 to protect sparse idle observations after a loss step; otherwise p=0.
Reset on selected-pair change; without observations use min.
Update only on a received packet, NEVER from ongoing silence: an outage MUST
NOT extend its own deadline. Implementations MAY use a more accurate inbound
loss estimate, but MUST obey signed bounds. Under independent erasures and an
accurate p with sufficient signed headroom, p^N <= 1e-4 per N-opportunity window.
This is a conditional model target, not a measured confidence guarantee: burst
correlation, RTT variation, estimator error and a binding max can violate it.
An issuer MUST ensure max+grace <= max_idle_ms/2; Economy therefore needs at
least 32000 ms QUIC idle timeout (resolve an unspecified preset upward, never
silently change an explicit idle override).


Tests use a deterministic virtual network with two NAT'd hosts and the ability to
move a host to a new address at time t, with the real interface poll reading the
moved host's stack. Each scenario runs >= 20 times; the median MUST NOT exceed the
target of the table in section 11 and the p95 MUST NOT exceed the target times 1.5
for a pass in CI. Tests of the quiet-application rows send exactly one write after
the event; continuous traffic hides QUIC probe backoff.
