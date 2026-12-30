#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Compiles the XDP program for one byte order. Needs clang, llvm and the libbpf
# headers.
#
#   scripts/bpf-build.sh el|eb out.o
set -eu
cd "$(dirname "$0")/.."
# -g: the loader needs the type information (BTF). llvm-strip then takes out the
# DWARF, which it does not need.
# -fdebug-compilation-dir: the same bytes in every directory.
# shellcheck disable=SC2086
"${CC:-clang}" -target "bpf$1" -mcpu=v3 -O2 -g -fdebug-compilation-dir=. -Wall -Werror ${CFLAGS:-} -c internal/xdpfilter/bpf/filter.c -o "$2"
"${STRIP:-llvm-strip}" -g "$2"
