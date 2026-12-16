#!/bin/sh
set -eu
mkdir -p dist
for a in "${@}"; do
 case "$a" in arm64|amd64) ;; *) exit 2;; esac
 f=".cache/net-$a.tar"
 test -f "$f" || sh scripts/network-tools.sh "$a"
 test "$(python3 scripts/netdigest.py "$f")" = "$(cat scripts/net-$a.sha256)" || { echo "Network tools checksum mismatch" >&2; exit 1; }
 docker buildx build --platform linux/"$a" --target gateway -t "flclashx-router:gateway-$a" --output "type=docker,dest=dist/flclashx-router-gateway-$a.tar" .
done
