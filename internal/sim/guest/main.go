// Command guest runs one deterministic simulation (package sim) and
// prints its result as JSON. The host test compiles it to wasip1 and runs
// it under wazero with the clock and randomness derived from the seed.
package main

import (
	"encoding/json"
	"flag"
	"os"
	"time"

	"github.com/BulzN/gslbd/internal/sim"
)

func main() {
	seed := flag.Uint64("seed", 1, "seed")
	features := flag.Uint("features", 0, "feature bit mask (sim.Features)")
	dur := flag.Duration("duration", 2*time.Minute, "virtual duration of the faulty phase")
	dir := flag.String("dir", "", "writable directory")
	trace := flag.Bool("trace", false, "write the event log to stderr")
	qos := flag.Float64("qos", 0, "failure-detector measurement: probe failure probability")
	rise := flag.Int("rise", 2, "rise, with -qos")
	fall := flag.Int("fall", 2, "fall, with -qos")
	burst := flag.Float64("burst", 0, "mean burst of failed probes, with -qos (0: independent)")
	cusum := flag.Bool("cusum", false, "the cusum detector, with -qos")
	healthy := flag.Float64("healthy", 0.01, "healthy loss, with -cusum")
	failed := flag.Float64("failed", 0.25, "failed loss, with -cusum")
	every := flag.Duration("every", 24*time.Hour, "wanted time between false downs, with -cusum")
	flag.Parse()
	if *qos > 0 {
		_ = json.NewEncoder(os.Stdout).Encode(sim.RunQoS(*seed, sim.QoSOptions{
			Loss: *qos, Burst: *burst, Rise: *rise, Fall: *fall,
			Cusum: *cusum, Healthy: *healthy, Failed: *failed, Every: *every, Duration: *dur,
		}))
		return
	}
	o := sim.Options{Seed: *seed, Features: sim.Features(*features), Duration: *dur, Dir: *dir} //nolint:gosec // bit mask
	if *trace {
		o.Trace = os.Stderr
	}
	_ = json.NewEncoder(os.Stdout).Encode(sim.Run(o))
}
