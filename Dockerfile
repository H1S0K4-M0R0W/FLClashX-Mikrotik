FROM --platform=$BUILDPLATFORM golang:1.26.4-alpine3.23@sha256:18b460dd17542c2ba43299a633cf6ebfc1115101509531471d7cfce1019af083 AS base
WORKDIR /src
FROM base AS frontend
COPY web web
RUN test -s web/index.html && test -s web/app.js && test -s web/style.css
FROM base AS backend
COPY go.* *.go ./
COPY vendor vendor
COPY --from=frontend /src/web web
ARG TARGETARCH
RUN --mount=type=cache,target=/root/.cache/go-build CGO_ENABLED=0 GOARCH=$TARGETARCH go build -mod=vendor -buildvcs=false -trimpath -ldflags="-s -w" -o /router .
FROM base AS core
ARG TARGETARCH
COPY scripts/core.sha256 .
COPY .cache/*.gz .cache/
RUN sha256sum -c core.sha256 && gzip -dc .cache/$TARGETARCH.gz >/mihomo && chmod 755 /mihomo && mkdir /data && chown 65532:65532 /data
FROM scratch AS explicit
ARG REVISION=unknown
ARG DATE
LABEL org.opencontainers.image.version="0.1.0-fcx4" org.opencontainers.image.revision=$REVISION org.opencontainers.image.created=$DATE org.opencontainers.image.licenses="GPL-3.0-only" mihomo="1.19.35" flclashx="64d0ef0b758f6b466478cd9b38611c569b483133"
COPY --from=base /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=base /usr/local/go/lib/time/zoneinfo.zip /zoneinfo.zip
ENV ZONEINFO=/zoneinfo.zip TZ=Europe/Moscow
COPY --from=core --chown=65532:65532 /data /data
COPY --from=backend /router /router
COPY --from=core /mihomo /mihomo
USER 65532:65532
EXPOSE 8080 7890 7890/udp 1053 1053/udp
ENTRYPOINT ["/router"]

# Separate image: only this target needs a dedicated namespace and NET_ADMIN.
FROM explicit AS gateway
ARG TARGETARCH
ADD .cache/net-${TARGETARCH}.tar /
USER 0:0
ENV MIHOMO_NETWORK_MODE=tproxy MIHOMO_MIXED_PORT=0 MIHOMO_ALLOW_LAN=false

FROM explicit AS standard
