#!/bin/sh
# Runs the rendezvous hashing vectors (TestVectors in internal/state) on six
# architectures, under qemu in Docker, and fails if any of them disagrees with
# the constants in the test. The architectures differ in word size (386), byte
# order (s390x) and floating point behaviour (arm64, ppc64le, s390x and riscv64
# may fuse a multiply and an add, amd64 does not), which is what the integer
# scoring in internal/state/hrw.go is there to make irrelevant.
#
# Usage: scripts/determinism.sh
set -eu
cd "$(dirname "$0")/.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
status=0
for arch in amd64 arm64 s390x ppc64le riscv64 386; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go test -c -o "$out/state_$arch" ./internal/state
	if docker run --rm --platform "linux/$arch" -v "$out":/w busybox "/w/state_$arch" -test.run 'TestVectors|TestNegLn|TestBeats|TestMovement' -test.count=1 >"$out/log_$arch" 2>&1; then
		echo "ok    $arch"
	else
		echo "FAIL  $arch"
		sed 's/^/      /' "$out/log_$arch"
		status=1
	fi
done
exit $status
