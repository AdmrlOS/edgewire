#!/bin/sh
# Network namespace topology for the EdgeWire NAT test. Linux, root only.
#
#   ewcli 10.77.0.2/24 --- 10.77.0.1 ewnat 192.0.2.1 --- 192.0.2.2 ewdev
#          (private)         MASQUERADE + stateful FORWARD       (public)
#
# The NAT namespace masquerades client traffic and only lets replies back in,
# so the device cannot reach the client's private address and the session has
# to come up through address-dependent hole punching with host candidates
# only (no STUN, no TURN).
#
# usage: setup.sh up | down
set -eu

CLI=ewcli
NAT=ewnat
DEV=ewdev

down() {
	for n in "$CLI" "$NAT" "$DEV"; do
		ip netns del "$n" 2>/dev/null || true
	done
}

up() {
	down
	for n in "$CLI" "$NAT" "$DEV"; do
		ip netns add "$n"
		ip -n "$n" link set lo up
	done

	# client side: ewcli/eth0 <-> ewnat/in0
	ip link add ewtmpc type veth peer name ewtmpci
	ip link set ewtmpc netns "$CLI" name eth0
	ip link set ewtmpci netns "$NAT" name in0
	ip -n "$CLI" addr add 10.77.0.2/24 dev eth0
	ip -n "$NAT" addr add 10.77.0.1/24 dev in0
	# deleting the primary address must keep the secondaries (address change test)
	ip netns exec "$CLI" sysctl -qw net.ipv4.conf.eth0.promote_secondaries=1

	# device side: ewdev/eth0 <-> ewnat/out0
	ip link add ewtmpd type veth peer name ewtmpdo
	ip link set ewtmpd netns "$DEV" name eth0
	ip link set ewtmpdo netns "$NAT" name out0
	ip -n "$DEV" addr add 192.0.2.2/24 dev eth0
	ip -n "$NAT" addr add 192.0.2.1/24 dev out0

	ip -n "$CLI" link set eth0 up
	ip -n "$DEV" link set eth0 up
	ip -n "$NAT" link set in0 up
	ip -n "$NAT" link set out0 up
	ip -n "$CLI" route add default via 10.77.0.1
	ip -n "$DEV" route add default via 192.0.2.1

	ip netns exec "$NAT" sysctl -qw net.ipv4.ip_forward=1
	ip netns exec "$NAT" iptables -P FORWARD DROP
	ip netns exec "$NAT" iptables -A FORWARD -i in0 -o out0 -j ACCEPT
	ip netns exec "$NAT" iptables -A FORWARD -i out0 -o in0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
	ip netns exec "$NAT" iptables -t nat -A POSTROUTING -s 10.77.0.0/24 -o out0 -j MASQUERADE
}

case "${1:-}" in
up) up ;;
down) down ;;
*)
	echo "usage: $0 up|down" >&2
	exit 2
	;;
esac
