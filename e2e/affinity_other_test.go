//go:build !linux

// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import "testing"

func stayOnCPU(_ *testing.T, f func()) { f() }
