#!/bin/sh
set -eu
mkdir -p .cache
for arch in amd64 arm64; do
  asset=$arch
  if [ "$arch" = amd64 ]; then asset=amd64-v1; fi
  if ! grep "/$arch.gz" scripts/core.sha256 | sha256sum -c - >/dev/null 2>&1; then
    curl -fSL --retry 3 "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-linux-$asset-v1.19.35.gz" -o ".cache/$arch.gz"
  fi
done
sha256sum -c scripts/core.sha256
