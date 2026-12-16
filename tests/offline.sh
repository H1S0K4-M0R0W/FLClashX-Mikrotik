#!/bin/sh
set -eu
image=flclashx-router:0.1.0-fcx4-amd64
id=$(docker run -d --network none "$image")
tmp=$(mktemp -d)
cleanup(){
 docker rm -f "$id" >/dev/null
 unlink "$tmp/token" 2>/dev/null || true
 rmdir "$tmp"
}
trap cleanup EXIT
sleep 1
docker cp "$id:/data/setup-token" "$tmp/token"
test "$(wc -c < "$tmp/token")" = 64
test "$(docker inspect --format '{{.State.Running}}' "$id")" = true
docker stop -t 10 "$id" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$id")" = 0
echo 'Offline setup and SIGTERM OK'
