// Package telemetry defines gslbd's metrics and logs in OpenTelemetry form.
//
// Design rules:
//   - The hot path never touches this package's locks or maps: it bumps
//     per-goroutine atomic shards owned by the component, and collectors
//     read those shards only when metrics are gathered.
//   - Cardinality is fixed by code, not by configuration: no metric has a
//     domain, backend, client or query-name attribute. Per-entity detail is
//     in the status API and the logs. A deployment with 10 or 100,000
//     domains exports the same ~40 series.
//   - Export is OTLP/HTTP with the JSON encoding, implemented here without
//     the OpenTelemetry SDK, and Prometheus text for pull setups. Both
//     render the same gathered metrics.
package telemetry

import (
	"fmt"
	"io"
	"strings"
	"sync"
)

// Kind is the OpenTelemetry metric point kind.
type Kind uint8

// Point kinds. Sum is a monotonic cumulative counter.
const (
	Sum Kind = iota
	Gauge
	ExpHistogram
)

// Attr is one metric attribute. Values come from small fixed sets.
type Attr struct{ Key, Value string }

// Point is one series of a metric.
type Point struct {
	Attrs []Attr
	Value int64      // Sum and Gauge
	Hist  *HistPoint // ExpHistogram
}

// Metric is a gathered metric with OpenTelemetry semantic-convention name
// and UCUM unit.
type Metric struct {
	Name   string
	Unit   string
	Help   string
	Kind   Kind
	Points []Point
}

// Collector appends its metrics.
type Collector func(add func(Metric))

// Registry gathers metrics from collectors.
type Registry struct {
	mu         sync.Mutex
	collectors []Collector
}

// Register adds a collector.
func (r *Registry) Register(c Collector) {
	r.mu.Lock()
	r.collectors = append(r.collectors, c)
	r.mu.Unlock()
}

// Gather runs every collector.
func (r *Registry) Gather() []Metric {
	r.mu.Lock()
	cs := append([]Collector(nil), r.collectors...)
	r.mu.Unlock()
	var out []Metric
	for _, c := range cs {
		c(func(m Metric) { out = append(out, m) })
	}
	return out
}

// Series counts the series in metrics, the cardinality a backend stores.
func Series(ms []Metric) int {
	n := 0
	for _, m := range ms {
		n += len(m.Points)
	}
	return n
}

// WritePrometheus renders metrics in the Prometheus text format, following
// the OpenTelemetry-to-Prometheus naming rules (dots to underscores, unit
// suffix, _total for counters). Histograms are exposed as count and sum
// only; the full distribution is in OTLP, so pull setups don't pay for 300
// bucket series.
func WritePrometheus(w io.Writer, ms []Metric) {
	for _, m := range ms {
		name := promName(m)
		switch m.Kind {
		case Sum:
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", name, m.Help, name)
			for _, p := range m.Points {
				fmt.Fprintf(w, "%s%s %d\n", name, promLabels(p.Attrs), p.Value)
			}
		case Gauge:
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", name, m.Help, name)
			for _, p := range m.Points {
				fmt.Fprintf(w, "%s%s %d\n", name, promLabels(p.Attrs), p.Value)
			}
		case ExpHistogram:
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s summary\n", name, m.Help, name)
			for _, p := range m.Points {
				l := promLabels(p.Attrs)
				fmt.Fprintf(w, "%s_count%s %d\n%s_sum%s %g\n", name, l, p.Hist.Count, name, l, p.Hist.Sum)
			}
		}
	}
}

func promName(m Metric) string {
	name := strings.ReplaceAll(m.Name, ".", "_")
	switch m.Unit {
	case "s":
		name += "_seconds"
	case "By":
		name += "_bytes"
	}
	if m.Kind == Sum {
		name += "_total"
	}
	return name
}

func promLabels(attrs []Attr) string {
	if len(attrs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, a := range attrs {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%s=%q", strings.ReplaceAll(a.Key, ".", "_"), a.Value)
	}
	b.WriteByte('}')
	return b.String()
}
