// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// stayOnCPU runs f on a thread that stays on one CPU.
func stayOnCPU(t *testing.T, f func()) {
	t.Helper()
	done := make(chan error)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		var set unix.CPUSet
		err := unix.SchedGetaffinity(0, &set)
		for cpu := 0; err == nil; cpu++ {
			if set.IsSet(cpu) {
				set.Zero()
				set.Set(cpu)
				if err = unix.SchedSetaffinity(0, &set); err == nil {
					f()
				}
				break
			}
		}
		done <- err
	}()
	if err := <-done; err != nil {
		t.Skip("cannot stay on one CPU:", err)
	}
}
