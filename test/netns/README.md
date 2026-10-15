# Network namespace tests

Linux only, needs root, `ip` and `iptables`. Skipped otherwise.

```
ewcli 10.77.0.2 --- 10.77.0.1 ewnat 192.0.2.1 --- 192.0.2.2 ewdev
```

`setup.sh up|down` builds the three namespaces. `ewnat` masquerades the client and forwards only
replies back in (`FORWARD` policy DROP), so the device cannot reach the client's private address and
the session has to come up from host candidates alone, with no STUN or TURN. The test binary
re-executes itself inside `ewcli` and `ewdev` (`ip netns exec`) as the client and device workers; the
parent only relays signalling frames between them over a unix socket.

- `TestSessionThroughNAT`: direct path through the NAT; the device must report the client as a
  peer-reflexive candidate on `192.0.2.1`; 1 MiB echoed intact and a numbered stream stays in order.
- `TestAddressChangeThroughNAT`: moves the client from `10.77.0.2` to `10.77.0.3` mid-session, triggers
  an ICE restart, and requires the same QUIC connection and the in-flight numbered stream to carry on
  from the new address.

```
sudo go test -v -count=1 ./test/netns
# from macOS, in a privileged container:
GOOS=linux GOARCH=arm64 go test -c -o /tmp/netns.test ./test/netns
docker run --rm --privileged -v /tmp/netns.test:/netns.test -v $PWD/test/netns/setup.sh:/work/setup.sh \
  alpine sh -c 'apk add -q iproute2 iptables && cd /work && /netns.test -test.v'
```

`EW_NETNS_DEBUG=1` prints the workers' ICE debug logs.
