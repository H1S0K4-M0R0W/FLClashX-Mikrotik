#!/bin/sh
set -eu
case "$1" in arm64|amd64) ;; *) exit 2;; esac
mkdir -p dist
docker buildx build --platform linux/"$1" --build-arg REVISION="$(git rev-parse HEAD 2>/dev/null || echo unknown)" --build-arg DATE="$(date -u +%FT%TZ)" -t "flclashx-router:0.1.0-fcx4-$1" --output "type=docker,dest=dist/flclashx-router-linux-$1.tar" .
