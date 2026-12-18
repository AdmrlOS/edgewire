#!/bin/sh
# Makes the frozen vectors vector-<alg>.json with OpenSSL 3.5 or later: a
# fresh key per algorithm, one signature over a fixed message with
# `openssl pkeyutl -sign -rawin` (pure, empty context). The private keys live
# in a temporary directory that is deleted on exit; they are never stored.
#
# Usage (from this directory): sh make-vectors.sh [path/to/openssl]
set -eu
OPENSSL=${1:-openssl}
TOOL=$("$OPENSSL" version)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

hexof() { od -An -v -tx1 "$1" | tr -d ' \n'; }

# alg, openssl name, public key size
for spec in Ed25519:ED25519:32 ML-DSA-87:ML-DSA-87:2592 SLH-DSA-SHA2-192s:SLH-DSA-SHA2-192s:48 ML-DSA-65:ML-DSA-65:1952; do
	alg=${spec%%:*}
	rest=${spec#*:}
	name=${rest%%:*}
	size=${rest#*:}
	printf 'admiral sigverify frozen vector: %s\n' "$alg" >"$tmp/msg"
	"$OPENSSL" genpkey -algorithm "$name" -out "$tmp/key.pem"
	"$OPENSSL" pkey -in "$tmp/key.pem" -pubout -outform DER -out "$tmp/pub.der"
	tail -c "$size" "$tmp/pub.der" >"$tmp/pub"
	"$OPENSSL" pkeyutl -sign -rawin -inkey "$tmp/key.pem" -in "$tmp/msg" -out "$tmp/sig"
	"$OPENSSL" pkeyutl -verify -rawin -pubin -inkey "$tmp/pub.der" -in "$tmp/msg" -sigfile "$tmp/sig" >/dev/null
	rm -f "$tmp/key.pem"
	printf '{\n "alg": "%s",\n "tool": "%s",\n "made": "openssl genpkey -algorithm %s; openssl pkeyutl -sign -rawin (testdata/make-vectors.sh); private key deleted",\n "pub": "%s",\n "msg": "%s",\n "sig": "%s"\n}\n' \
		"$alg" "$TOOL" "$name" "$(hexof "$tmp/pub")" "$(hexof "$tmp/msg")" "$(hexof "$tmp/sig")" >"vector-$alg.json"
	echo "vector-$alg.json"
done
