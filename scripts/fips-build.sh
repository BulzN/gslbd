#!/bin/sh
# Build gslbd the way the image does, and refuse any other FIPS module.
# scripts/fips-module is the only copy of the required build id
# (Go Cryptographic Module v1.0.0, CMVP certificate #5247).
set -eu
if [ "$#" -lt 2 ]; then
	echo "usage: fips-build.sh <output> [go build flags...] <package>" >&2
	exit 2
fi
out=$1
shift
here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
id=$(tr -d '[:space:]' < "$here/fips-module")
CGO_ENABLED=0 GOFIPS140=v1.0.0 go build -o "$out" "$@"
got=$(go version -m "$out" | grep 'GOFIPS140=' || true)
printf '%s\n' "$got"
case "$got" in
*"GOFIPS140=${id}"*) ;;
*)
	echo "want GOFIPS140=${id}" >&2
	exit 1
	;;
esac
