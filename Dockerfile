# syntax=docker/dockerfile:1
# OCI image for gslbd, FIPS 140-3: Red Hat Hardened Images (images.redhat.com,
# served from registry.access.redhat.com/hi, no subscription needed), pinned
# by digest (OpenSSF Scorecard "Pinned-Dependencies"); refresh deliberately.
#
# Builder: Red Hat's Go 1.27 toolchain. The binary is static (CGO off) and
# links the Go Cryptographic Module v1.0.0 (GOFIPS140=v1.0.0). The required
# build id is scripts/fips-module (CMVP certificate #5247). FIPS status
# lives in the binary; the final image holds no other cryptography.

# The XDP program. It runs in the kernel, so it is the same for every platform
# but for the byte order, and is compiled once on the machine that builds.
FROM --platform=$BUILDPLATFORM debian:stable-slim@sha256:09afc6087a444deec19abd798c3329eb75ced50e45e37455e4fe638ef4bc84db AS bpf
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang llvm libbpf-dev \
 && rm -rf /var/lib/apt/lists/* \
 && ln -sf /usr/include/$(uname -m)-linux-gnu/asm /usr/include/asm
WORKDIR /src
COPY internal/xdpfilter/bpf/filter.c ./internal/xdpfilter/bpf/
COPY scripts/bpf-build.sh ./scripts/
RUN for order in el eb; do sh scripts/bpf-build.sh $order internal/xdpfilter/bpf/filter_$order.o; done

FROM registry.access.redhat.com/hi/go:1.27-fips-builder@sha256:7b3cbc98f4c75f1c55f63e947fbbf43cb42ec9fae1db40d7adc2119c7a89195c AS build
ARG VERSION=devel
WORKDIR /src
COPY go.mod go.sum ./
# go mod verify: every module matches go.sum, whose hashes are anchored in
# the sum.golang.org transparency log.
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
COPY --from=bpf /src/internal/xdpfilter/bpf ./internal/xdpfilter/bpf
COPY scripts/fips-build.sh scripts/fips-module scripts/notices.sh ./scripts/
COPY LICENSE COPYRIGHT ./
RUN sh ./scripts/notices.sh /out/licenses
# Static, reproducible binary: no cgo, no build paths, no build id.
# scripts/fips-build.sh fails unless the certified module is the one linked.
RUN sh ./scripts/fips-build.sh /out/gslbd -trimpath -buildvcs=false -ldflags="-s -w -buildid= -X main.releaseVersion=${VERSION}" ./cmd/gslbd

# Hardened static base: CA certificates, time zone data and a non-root user
# (65532); no shell, no package manager, no libc. The process listens on
# unprivileged ports (5353, 9353): map 53 to 5353 in the Service or with -p,
# so the container needs no capabilities at all.
FROM registry.access.redhat.com/hi/static@sha256:a40de62106cb9a119a7877dd1ebfa91ba7a3e6f1b300ee6cb299eaa48e348d3d
ARG VERSION=devel
COPY --from=build /out/gslbd /gslbd
COPY --from=build /out/licenses /licenses
COPY deploy/container.yaml /etc/gslbd/gslb.yaml
USER 65532:65532
EXPOSE 5353/udp 5353/tcp 9353/tcp
LABEL org.opencontainers.image.title="gslbd" \
      org.opencontainers.image.description="Authoritative DNS GSLB with health checks, geo steering, RRL, DNSSEC and an XDP pre-filter" \
      org.opencontainers.image.source="https://github.com/BulzN/gslbd" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.base.name="registry.access.redhat.com/hi/static"
# FIPS mode on (the module's self-tests and integrity check run at start).
ENV GSLBD_CONFIG=/etc/gslbd/gslb.yaml GODEBUG=fips140=on
ENTRYPOINT ["/gslbd"]
