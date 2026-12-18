# EdgeWire fast failover: implementation, method and measurements

Normative behaviour is `spec/paths.md`; this file records how the reference layout
implements it, how the numbers were measured and what limits of pion/ice and
quic-go shape the design. The baseline is an earlier experiment without the
failover mechanisms; its numbers are the reference in `spec/paths.md` section
11.1 and are compared below.

## AdmrlOS v0.64 / BBR regression check

After moving to the AdmrlOS quic-go v0.64 fork with BBR, the focused failover
matrix (scenarios a, b and s, Fast profile, zero and real latency, five runs
each) passed with 30 rows. Stream interruption ranges in ms:

| Scenario | 0 ms RTT | 40 ms RTT + 150 ms signalling |
|---|---:|---:|
| Client address change | 326.882–346.471 | 399.307–418.390 |
| Device address change | 326.962–328.866 | 344.307–346.110 |
| Silent death | 1779.014–1827.619 | 2228.867–2314.734 |

These match the existing Fast envelope; no regression detected in these three
scenarios. A first unrestricted measurement command hit its 10-minute harness
timeout; it is not a passing full-matrix run. The focused rerun above is the
verified check. At 18% loss / 600 ms RTT, separate 30-second ICE tests measured
Fast idle 2 restarts per endpoint, Fast loaded zero, Economy idle/loaded zero,
and signed loss-aware 500/3600/250 idle/loaded zero (seed 42). Those are short
samples, not false-alarm probability bounds; see transport-evaluation.md.

## What is implemented (all in `internal/path`, wired by `internal/client` and `internal/server`)

| Spec | Mechanism | Where |
|---|---|---|
| 2, 3 | ICE profile; direct / TURN UDP / TURNS only; path policy auto, direct-only, relay-only | `ICEConfig`, `client.Options.PathPolicy`, `ICEPath.Wait`/`storePair` |
| 4, 4.1 | restart / cand / eof frames; `cur+1` only; glare-safe generations; idempotent repeats; same-credential resend (1 s x3 then 3 s, and `Resend()` on signalling reconnect); remote accept 1 per 1 s and 5 per 30 s; device replays candidates | `ice_gen.go`, `recoverLoop` in `ice_recover.go` |
| 6.1 T1 | interface address poll every 250 ms, 100 ms coalescing, fires only when the selected pair's base address vanished | `netwatch.go`, `netLoop`, `selectedBaseGone` |
| 6.1 T2 | silence for the adaptive signed min/max threshold plus `restart_grace_ms` | `recoverLoop` |
| 6.2 | immediate restart frame, trickle without waiting for gathering, `OnNetChange` hook for the signalling reconnect, 50 ms checks for at least 3 s, path event on the first valid pair, QUIC kick on the first valid pair of a generation | `startGen`, `ICEConfig.OnNetChange`, `session.Conn.forwardPathEvents` |
| 6.3 | recovery until a path is valid or the QUIC idle timeout closes the session `NO_PATH` | no ICE Failed state (`WithFailedTimeout(0)`), `conn.go` idle mapping |
| 7.1 | grant liveness (Fast 500/1500/250, Economy 2000/5000/1000, custom within bounds) applied to each side's agent | `ICEConfig.Liveness` from `grant.Liveness` |

Hooks a client SDK (phase 3) must use: `client.Options.OnNetChange` (drop and
re-establish the signalling connection immediately; spec/paths.md 5),
`ICEPath.Resend()` after the signalling connection is back (4.1 rule 4),
`Options.NetChange` to feed an OS notification source, `Options.Net` for tests.

Differences from the experiment: failover is no longer opt-in (`path.Failover`
is gone; behaviour follows the grant's liveness and the watch always runs for
customer sessions), the standby relay was not ported (rejected in spec section
8), and the retry of an answered generation without a valid pair is 4 s (see
Findings).

## Method

- Harness: `internal/testkit/netchange.go` (a pion vnet LAN with a device, a client
  that can move to a second address, and a TURN server; `Move`, `MoveDev`,
  `Blackhole`, `CutDirect`, `SetLoss`) driven by a measurement test that is not
  part of this repository. Real clock, real pion ICE, real quic-go, real EdgeWire sessions
  (`client.Dial` / `server.Accept`) with a customer grant (no NATS path).
- Traffic: an 8-byte echo every 20 ms on a stream and a datagram flow. Interruption =
  the longest gap between echoes that ends after the event, as in the experiment.
  Quiet-app scenarios send exactly one write after the event.
- Latency modes: `0` (zero-latency LAN, zero-delay in-memory signalling) and `real`
  (20 ms one way on the LAN = 40 ms RTT; 75 ms one way on signalling = 150 ms RTT).
- 5 runs per scenario and latency, two runs in parallel on one machine (Apple
  silicon); medians and min-max reported. Variants: `fast` (default), `economy`
  and `fast-nowatch` (T1 off: silence is the only detector).

Scenario keys: a client IP change; b device IP change; c/f the same with a TURN
candidate; s silent death (device address vanishes and neither side's watch is
told, so only T2 can detect it); e direct path cut with TURN reachable; d/d6 3 s
and 6 s blackhole without address change; x both ends change at once; l 10% random
loss on every packet for 20 s, path alive; g/h client change with signalling down
10/18 s; qa/qg quiet app after a client change / with signalling down 10 s; idle.

## Results

### Fast profile, T1 on, 5 runs each (median seconds, min-max in brackets, restarts per side)

Interruption is the longest echo gap that ends after the event.

| Scenario | Target | 0 ms: median (min-max) | restarts c/d | 40 ms RTT + 150 ms signalling: median (min-max) | restarts c/d |
|---|---|---|---|---|---|
| Client address change | < 1 s | 0.33 (0.32-0.34) | 1/1 | 0.40 (0.40-0.40) | 1/1 |
| Device address change | < 1 s | 0.32 (0.30-0.32) | 1/1 | 0.42 (0.41-0.66) | 1/1 |
| Client change, TURN available | < 1 s | 0.32 (0.32-0.32) | 1/1 | 0.44 (0.41-0.49) | 1/1 |
| Device change, TURN available | < 1 s | 0.32 (0.30-0.32) | 1/1 | 0.69 (0.45-0.70) | 1/1 |
| Silent death (device address vanishes, no local signal) | < 3 s | 1.82 (1.82-1.82) | 1/1 | 2.31 (2.24-2.32) | 1/1 |
| Direct path cut, relay reachable | < 3 s | 1.84 (1.82-1.84) | 1/1 | 2.52 (2.46-2.54) | 1/1 |
| 3 s blackhole | outage + 0.2 s (3.2) | 3.03 (3.01-3.04) | 1/1 | 3.12 (3.12-3.17) | 1/1 |
| 6 s blackhole | outage + 0.2 s (6.2) | 6.02 (6.02-6.03) | 2/2 | 6.36 (6.36-6.43) | 2/2 |
| Both ends change at once | < 5 s | 0.32 (0.32-0.32) | 1/1 | 0.38 (0.31-0.41) | 1/1 |
| 10% loss, path alive (20 s window) | no restart storm | 0.10 (0.08-0.16) | 0/0 | 0.28 (0.22-0.32) | 0/0 |
| Quiet app after client change | < 1 s | 0.32 (0.32-0.32) | 1/1 | 0.45 (0.37-0.45) | 1/1 |
| Quiet app, client change + signalling down 10 s | outage + 0.2 s (10.2) | 10.00 (10.00-10.00) | 2/2 | 10.32 (10.32-10.33) | 2/2 |
| Client change, signalling down 10 s (busy app) | outage + 0.2 s | 10.01 (10.01-10.02) | 2/2 | 10.28 (10.28-10.29) | 2/2 |
| Client change, signalling down 18 s (busy app) | outage + 0.2 s | 18.41 (18.39-18.41) | 2/2 | 18.28 (18.27-18.29) | 2/2 |

### Liveness profile and watch variants (0 ms / 40 ms RTT, median seconds)

`fast` is the default (T1 on, Fast grant). `economy` is the Economy grant with T1 on. `fast-nowatch` is the Fast grant with T1 disabled on both sides, so silence is the only detector.

| Scenario | fast (T1+Fast) | economy | fast-nowatch (T2 only) |
|---|---|---|---|
| Client address change | 0.33 / 0.40 | 0.32 / 0.40 | 1.82 / 2.26 |
| Device address change | 0.32 / 0.42 | 0.32 / 0.42 | 1.82 / 2.29 |
| Silent death (device address vanishes, no local signal) | 1.82 / 2.31 | 7.57 / 7.51 | 1.82 / 2.29 |
| Direct path cut, relay reachable | 1.84 / 2.52 | 7.58 / 7.74 | 1.84 / 2.54 |
| Quiet app after client change | 0.32 / 0.45 | 0.32 / 0.45 | 1.32 / 2.31 |


Notes: restarts are the median number of agent restarts per side during the
scenario window (client/device). The 3 s blackhole costs one restart per side and the
6 s blackhole two (the experiment measured 1 and 3). Under 10% loss neither side
restarted in any of the 10 runs.

### Liveness profile and watch variants (0 ms / 40 ms RTT, median seconds)

`fast` is the default (T1 on, Fast grant). `economy` is the Economy grant with T1 on. `fast-nowatch` is the Fast grant with T1 disabled on both sides, so silence is the only detector.

| Scenario | fast (T1+Fast) | economy | fast-nowatch (T2 only) |
|---|---|---|---|
| Client address change | 0.33 / 0.40 | 0.32 / 0.40 | 1.82 / 2.26 |
| Device address change | 0.32 / 0.42 | 0.32 / 0.42 | 1.82 / 2.29 |
| Silent death (device address vanishes, no local signal) | 1.82 / 2.31 | 7.57 / 7.51 | 1.82 / 2.29 |
| Direct path cut, relay reachable | 1.84 / 2.52 | 7.58 / 7.74 | 1.84 / 2.54 |
| Quiet app after client change | 0.32 / 0.45 | 0.32 / 0.45 | 1.32 / 2.31 |


Idle cost (20 s, relay available, Fast): 164 packets and 14188 bytes per 20 s for
both directions = 8.2 packets/s, 709 bytes/s, 61 MB/day per idle session. This is
identical to the experiment's measurement (spec/paths.md 7.3).


## Findings

Compared with `spec/paths.md` section 11 (targets are SHOULDs):

- Met: client change 0.33 s (0.40 s at 40 ms RTT), device change 0.32 s (0.42 s;
  0.69 s median with a TURN candidate, range 0.45-0.70), silent death 1.82 s / 2.31 s,
  direct path cut with relay reachable 1.84 s / 2.52 s, 3 s blackhole 3.03 s,
  quiet app after a client change 0.32 s / 0.45 s, both ends changing at once
  0.32 s / 0.38 s (a new measurement; target < 5 s), 10% loss with no restart and a worst
  echo gap of 0.10 s / 0.28 s, signalling outage of 10 s with a quiet app
  10.00 s / 10.32 s.
- Close to the allowance: 3 s blackhole at 40 ms RTT 3.12 s (spec allows
  outage + 0.2 s = 3.2 s; a tighter 3.1 s figure was not met), 6 s blackhole at 40 ms
  RTT 6.36 s (allowance 6.2 s, missed by 0.16 s). The cause is the signalling round
  trip and candidate trickle of the restart that is under way when the path returns
  (a restart starts at about 5.75 s, the path returns at 6.0 s, and its valid
  pair needs the 150 ms signalling RTT and one 40 ms ICE and QUIC round trip each).
  It depends on the phase of the outage against the retry schedule. Not fixed:
  probing longer than the 3 s of spec 6.2 rule 4 would remove the phase effect but
  is an unmeasured change of the measured setting.
- Busy-app signalling outage of 10 s / 18 s: 10.01 s / 10.28 s and 18.41 s /
  18.28 s (the experiment had 18.21 s at 0 ms: 0.2 s more here at 0 ms, the same
  mechanism).
- Economy keeps the locally detected rows (0.32 s) and silence-only rows at 7.5-7.7 s
  (5 s disconnected + 1 s grace + restart), as expected.
- With T1 disabled (T2 only) the quiet-app row is 1.32 s / 2.31 s instead of 0.32 s:
  the kick does not help when the restart itself waits for the silence timer.

Defects found and fixed while measuring (each is in the history of this branch):

1. A 6 s blackhole took 7.8 s with a 6 s retry for an answered generation without a
   valid pair (the first restart's 3 s of checks end before the path returns, the
   next restart waited). The retry is now `checkWindow + 1 s` = 4 s: 6.02 s.
2. That retry was timed from the start of the generation. After a signalling outage the
   answer arrives late, so the generation looked stale at once and a spurious extra
   restart followed (11.50 s and three restarts per side at 40 ms RTT, signalling
   down 10 s). It is now timed from the arrival of the answer: 10.28 s, two restarts.
3. T1 compared against an address baseline taken when the watcher goroutine first
   ran; a change that happened before that was missed and left T2 to detect it
   (1.85 s instead of 0.3 s). The baseline is now taken when the path is created.
4. A direct-only dial over a relayed pair returned success once (the pair callback
   had not stored the pair yet and the default Info is Direct). `Wait` now stores
   the selected pair itself if the callback has not run. This was seen once and not
   reproduced after the change in 5 repeated runs, so the cause is inferred, not proven.

Deviations from the spec text:

- 4.1 rule 5 (previous credentials valid for 2 s after the new pair): not
  implementable on pion, whose `Restart` replaces the credentials at once. The
  previous generation is discarded at the restart. No measured scenario depends on it.
- 4.1 rule 2: on a same-generation frame from the peer when this side restarted
  too, the own restart is repeated once. The spec says "if not acknowledged by any later frame"; a
  frame cannot be told apart from an answer, so the repeat is unconditional (one extra
  frame set per recovery, ignored by the peer as an idempotent repeat).
- 6.3: the spec does not say when an answered generation without a valid pair is
  replaced; the implementation uses 4 s from the answer (finding 1 and 2).

Not measured: a real NAT rebinding (represented by silence), real NATS signalling
latency, TURNS (TURN over TLS/TCP) recovery (the vnet TURN server is UDP only; the pair classification
is shared with TURN/UDP), 20 repeats for a CI-grade p95 (5 runs here), the lowest safe
remote-restart interval, and acceptance of `g > cur + 1`.


## Source limits that shape the design (pion/ice v4.4.7, pion/turn v5.1.2, quic-go v0.63.0)

These were established in the experiment and have not changed with the version pins above.

- `Agent.Restart` is break-before-make: it clears the checklist, drops the selected
  pair and deletes all candidates, and it replaces the local credentials at once.
  A restart during a mere hole is destructive until a pair is valid again, so a
  restart needs evidence (T1) or a long enough silence (T2). It also means the
  previous generation's credentials cannot be kept for 2 s after the new pair
  (spec/paths.md 4.1 rule 5): they are discarded at the restart.
- ICE `Failed` wipes the agent. Customer sessions have no packet fallback that
  could use it, so the failed timeout is disabled and recovery runs until the QUIC
  idle timeout.
- Keepalive is sent only on the selected pair; other valid pairs are not probed, so
  failover between valid pairs on failure needs a second agent (the rejected
  standby relay).
- TURN allocations are bound to the client's 5-tuple and pion/turn has no RFC 8016
  mobility, so a warm relay does not survive an address change.
- quic-go doubles the PTO per probe (capped at 60 s) and resets it only on an ack
  of a new packet or on path migration; there is no public API to reset it or force
  a probe. EdgeWire presents one fixed virtual remote address, so quic-go sees no
  migration. An ack-eliciting datagram on the recovered path (the kick, spec 9)
  restarts the exchange.
- pion checks a pair for `MaxBindingRequests` requests (default 7): at a 50 ms check
  interval that is 350 ms, so the value is raised to 60 (3 s) or a restart during a
  short outage gives up almost at once.
- pion reports the selected pair through a callback; `Wait` reads the pair itself if the
  callback has not run, as a precaution (finding 4).
- From pion/ice v4.4.10 the related address of server-reflexive and relayed candidates
  is 0.0.0.0 or :: port 9 (RFC 8839 section 5.1), locally as well as signalled, and a
  relayed candidate's revealed related address is the TURN-mapped address, not the
  local socket. The base socket and address used by the direct path and T1 come from
  the server answers on the sockets EdgeWire opened (`internal/path/socket.go`).
- pion accepts a relay pair about 2 s after the first successful check
  (relay acceptance wait), so for relayed recoveries the first valid pair precedes
  nomination by about that long.
