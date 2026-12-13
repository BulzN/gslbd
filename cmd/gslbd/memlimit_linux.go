//go:build linux

package main

import (
	"log/slog"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// setMemoryLimit sets GOMEMLIMIT to 90% of the cgroup v2 memory limit when
// the operator did not set it. The GC then works harder as the container
// nears its limit instead of the kernel OOM-killing the process. GOGC stays
// at its default: the hot path does not allocate, so there is little to tune.
// GOMAXPROCS needs nothing: since Go 1.25 the runtime honours cgroup CPU
// limits itself.
func setMemoryLimit(log *slog.Logger) {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	raw, err := os.ReadFile("/sys/fs/cgroup/memory.max")
	if err != nil {
		return
	}
	limit, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || limit <= 0 { // "max" means unlimited
		return
	}
	debug.SetMemoryLimit(limit / 10 * 9)
	log.Info("memory limit set from cgroup", "cgroup_bytes", limit, "gomemlimit_bytes", limit/10*9)
}
