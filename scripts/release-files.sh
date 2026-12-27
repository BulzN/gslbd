#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Copies the binaries out of a release image and packs what a release holds:
# for each platform a tarball and an SPDX bill of materials, and the changes
# since the last release.
#
#   scripts/release-files.sh ghcr.io/bulzn/gslbd@sha256:... 0.4.0 dist
set -eu
image=$1 version=$2 out=$3
root=$(cd "$(dirname "$0")/.." && pwd)
# Pinned by digest, the same one make sbom uses.
syft=$(sed -n 's/^SYFT_IMAGE *:= *//p' "$root/Makefile")
module=$(tr -d '[:space:]' < "$root/scripts/fips-module")
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

"$root/scripts/changes.sh" "$version" > "$out/CHANGES.md"

for arch in amd64 arm64 s390x; do
  name=gslbd_${version}_linux_${arch}
  docker pull -q --platform "linux/$arch" "$image" > /dev/null
  id=$(docker create --platform "linux/$arch" "$image")
  docker cp -q "$id:/gslbd" "$work/gslbd"
  rm -rf "$work/licenses"
  docker cp -q "$id:/licenses" "$work/licenses"
  docker rm "$id" > /dev/null

  # What was built is what was meant: the architecture and the FIPS module.
  go version -m "$work/gslbd" > "$work/buildinfo"
  grep -q "GOARCH=$arch" "$work/buildinfo"
  grep -q "GOFIPS140=$module" "$work/buildinfo"
  if [ "$arch" = amd64 ]; then grep -q 'GOAMD64=v1' "$work/buildinfo"; fi

  tar -C "$work" -czf "$out/$name.tar.gz" gslbd licenses
  docker run --rm -v "$work":/work:ro "$syft" file:/work/gslbd -o spdx-json -q > "$out/$name.spdx.json"
done
