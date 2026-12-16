#!/bin/sh
set -eu
case "$1" in amd64) arch=x86_64;;arm64) arch=aarch64;;*) exit 2;;esac
mkdir -p .cache
keybox=$(docker create --platform "linux/$1" alpine:3.23.4@sha256:5b10f432ef3da1b8d4c7eb6c487f2f5a8f096bc91145e68878dd4a5019afde11)
trap 'docker rm "$keybox" >/dev/null' EXIT
docker cp "$keybox":/etc/apk/keys - | docker run -i --rm golang:1.26.4-alpine3.23@sha256:18b460dd17542c2ba43299a633cf6ebfc1115101509531471d7cfce1019af083 sh -ec '
tar xf - -C /tmp
apk --arch "$1" --root /net --initdb --no-cache --no-scripts --keys-dir /tmp/keys --repositories-file /dev/null -X https://dl-cdn.alpinelinux.org/alpine/v3.23/main add iproute2-minimal=6.17.0-r0 nftables=1.1.5-r2 >&2
cd /net
tar cf - usr/sbin/nft sbin/ip usr/lib/*.so* lib/*.so.* lib/apk/db/installed
' sh "$arch" >".cache/net-$1.tar.tmp"
mv ".cache/net-$1.tar.tmp" ".cache/net-$1.tar"
