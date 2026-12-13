package telemetry

import "runtime/metrics"

// Go runtime metrics under the OpenTelemetry semantic-convention names
// (go.*), read with runtime/metrics, which does not stop the world.
var runtimeDefs = []struct {
	name, unit, help string
	kind             Kind
	keys             []string // value = keys[0] - keys[1] (if present)
}{
	{"go.memory.used", "By", "Memory used by the Go runtime.", Gauge, []string{"/memory/classes/total:bytes", "/memory/classes/heap/released:bytes"}},
	{"go.memory.limit", "By", "Go runtime soft memory limit (GOMEMLIMIT).", Gauge, []string{"/gc/gomemlimit:bytes"}},
	{"go.memory.allocated", "By", "Memory allocated to the heap by the application.", Sum, []string{"/gc/heap/allocs:bytes"}},
	{"go.memory.allocations", "{allocation}", "Heap allocations by the application.", Sum, []string{"/gc/heap/allocs:objects"}},
	{"go.memory.gc.goal", "By", "Heap size target for the end of the GC cycle.", Gauge, []string{"/gc/heap/goal:bytes"}},
	{"go.goroutine.count", "{goroutine}", "Live goroutines.", Gauge, []string{"/sched/goroutines:goroutines"}},
	{"go.processor.limit", "{thread}", "OS threads that can execute Go code at once (GOMAXPROCS).", Gauge, []string{"/sched/gomaxprocs:threads"}},
	{"go.config.gogc", "%", "Heap growth target percentage (GOGC).", Gauge, []string{"/gc/gogc:percent"}},
}

// RuntimeCollector reports the Go runtime metrics.
func RuntimeCollector(add func(Metric)) {
	var samples []metrics.Sample
	for _, d := range runtimeDefs {
		for _, k := range d.keys {
			samples = append(samples, metrics.Sample{Name: k})
		}
	}
	metrics.Read(samples)
	i := 0
	for _, d := range runtimeDefs {
		var v int64
		for j := range d.keys {
			s := samples[i]
			i++
			if s.Value.Kind() != metrics.KindUint64 {
				continue
			}
			if j == 0 {
				v = int64(s.Value.Uint64()) //nolint:gosec // memory sizes fit in int64
			} else {
				v -= int64(s.Value.Uint64()) //nolint:gosec // memory sizes fit in int64
			}
		}
		add(Metric{Name: d.name, Unit: d.unit, Help: d.help, Kind: d.kind, Points: []Point{{Value: v}}})
	}
}
