//go:build race

package sim

// The guest runs in wazero, not under the race detector: instrumenting
// the host only makes the simulation slower.
const raceEnabled = true
