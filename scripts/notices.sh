#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Copies the license, notice and patent texts of every module that is linked
# into gslbd. MIT, BSD, ISC and Apache-2.0 all ask that they travel with a copy
# of the program. Fails when a module has none.
#
#   scripts/notices.sh out
set -eu
out=$1
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
mkdir -p "$out"
cp LICENSE COPYRIGHT "$out"
mods=$(GOOS=linux go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' ./cmd/gslbd | sort -u)
echo "$mods" | while read -r path dir; do
	[ -n "$path" ] || continue
	mkdir -p "$out/$path"
	for f in "$dir"/LICENSE* "$dir"/COPYING* "$dir"/NOTICE* "$dir"/PATENTS* "$dir"/AUTHORS*; do
		if [ -f "$f" ]; then cp "$f" "$out/$path/"; chmod 644 "$out/$path/${f##*/}"; fi
	done
	ls "$out/$path"/LICENSE* > /dev/null # or set -e ends it here
done
# The standard library has the license of golang.org/x, word for word, and not
# every toolchain carries the file.
mkdir -p "$out/go"
cp "$out/golang.org/x/sys/LICENSE" "$out/go/LICENSE"
