#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Prints what a version changes, from CHANGELOG.md. A release without a section
# there is a mistake, so that fails.
#
#   scripts/changes.sh 0.4.0
set -eu
awk -v v="$1" '$1 == "##" {on = ($2 == v); found = found || on} on; END {exit !found}' "$(dirname "$0")/../CHANGELOG.md" ||
	{ echo "CHANGELOG.md has no section $1" >&2; exit 1; }
