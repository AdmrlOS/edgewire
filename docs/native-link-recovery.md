# Native inventory and same-address link recovery

## Cause and correction

`transport.NewInterface(net.Interface)` copies interface metadata but leaves the
transport-private address list empty. The native watcher therefore saw no usable
addresses, suppressing T1 and the restart-time private-host fallback. Native
inventory now copies each real interface's `Addrs()` with `AddAddress` before
applying the existing UP/interface/address filters. No public API changed.

The real-stack tests compare inventory with up-interface addresses also present
in `net.InterfaceAddrs`, and verify that an empty-candidate agent still permits
private peers when its real host has a private address. Both tests failed before
the inventory correction and passed afterwards.

## Same-address bounce

Track loss AND restoration of the selected base across restart. Interface flags
are part of usable inventory: keeping the IP configured on a DOWN interface does
not hide a bounce. The restoration edge reconnects signalling and replays the
current generation. Once it is answered, refresh sockets/checks with the SAME
credentials/generation, preserving accepted remote candidates. This avoids both
the four-second no-pair wait and the peer's one-second new-generation rate limit.
Unanswered restarts never skip a generation. Silence-only recovery retains the
four-second answered-generation fallback. Normative text: paths 6.1 and 6.3.

`TestDeviceLinkBounceSameAddress` uses real Pion ICE over delayed vnet inside
`testing/synctest`, the actual 250 ms interface poll plus 100 ms coalescing,
40 ms network RTT, a device interface which keeps its IP while DOWN, and
signalling dropped throughout the outage. Reconnect replays the empty-candidate
generation; the test requires both paths valid within 440 ms after UP, verifies
data delivery, unchanged credentials and generation, both signalling hooks, and
no further restart over five seconds. A second variant answers while the link is
down, including expiry of the ordinary four-second retry during a six-second
outage. A Go overlay using pre-fix recovery code fails all three same-address
signalling-outage cases; the fixed code passes.

| Device link DOWN | Recovery after UP | Total interruption (valid pair) | Budget |
|---|---:|---:|---:|
| 1 s | 350 ms | 1.350 s | 1.440 s |
| 3 s | 350 ms | 3.350 s | 3.440 s |
| 6 s | 350 ms | 6.350 s | 6.440 s |

These are virtual-clock ICE results, not live QUIC/application measurements.
The post-recovery application packet is separately asserted. Live retest remains
required; no production or device changes were made.

## First-valid-pair instrumentation

`Diagnostics.FirstValidPair` records the first locally observed succeeded ICE
pair in the current generation, independently of nomination. It resets on a new
generation, remains zero until a valid pair is observed, and survives event loss.
`EventFirstValidPair` carries the same `At` and `Generation`; sampling during
recovery is every 50 ms (host scheduling can add delay). The debug event name is
`ice_first_valid_pair`. This is an observation timestamp, not a fabricated exact
STUN transition timestamp. No new network frame or signed-grant field is added.
Section 11 now starts the local-change target at address usability; link-down
receive gaps and link-UP command timings remain informative. Historical live
rows do not establish address readiness or first-valid-pair timing.

## Native-path audit

The only production `NewInterface` call in this repository was in netwatch.
Gathering uses socketNet -> freshNet -> stdnet, whose UpdateInterfaces populates
addresses with AddAddress. freshNet refreshes this snapshot on Interfaces() and
serializes access; socketNet embeds and delegates interface operations. Pion
candidate gathering/filtering enumerates that stack. Consent runs on gathered
candidate sockets, not a separately constructed interface inventory. Private
candidate admission's restart-time fallback is the corrected localAddrs. The
other NewInterface calls are test fixtures and explicitly populate addresses.

Validation artifacts are under
`~/.hermes/cache/scratch/ew-native-gates/` (individual logs and exact exit files).

Final local gates: two sequential `go test -race -count=1 ./...` runs exited 0;
`go vet ./... ./examples/...` exited 0; combined FECOverLossyPath and
FECStartupProtection race gate `-count=50` exited 0; both bounce variants
`-race -count=50 -cpu=1,4,12` exited 0. Gofmt and diff-check are clean.
Fast failover a/b/s at 0 and 40 ms RTT, five runs per cell, recovered **30/30**:

| Scenario | 0 ms median (range), ms | 40 ms median (range), ms |
|---|---:|---:|
| a: client address change | 325.329 (301.814–341.956) | 406.609 (404.710–412.545) |
| b: device address change | 321.563 (297.515–324.789) | 346.958 (343.950–635.846) |
| s: silent device change | 1822.291 (1775.055–1825.889) | 2247.087 (2235.450–2258.827) |

The vnet fixtures emit Pion's existing mDNS bind warnings on macOS; no test
failures or race reports occurred. The bounce timings above cover the specific
live sequence, but do not replace the pending live-hardware repeat.
