// Package telemetry defines gslbd's metrics and logs in OpenTelemetry form.
//
// Design rules:
//   - The hot path never touches this package's locks or maps: it bumps
//     per-goroutine atomic shards owned by the component, and collectors
//     read those shards only when metrics are gathered.
//   - Cardinality is fixed by code, not by configuration: no metric has a
//     domain, backend, client or query-name attribute. Per-entity detail is
//     in the status API and the logs. A deployment with 10 or 100,000
//     domains exports the same ~65 series.
//   - Export is OTLP/HTTP with the JSON encoding, implemented here without
//     the OpenTelemetry SDK, and Prometheus text or OpenMetrics for pull
//     setups. All render the same gathered metrics.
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
func WritePrometheus(w io.Writer, ms []Metric) { writeText(w, ms, false) }

// WriteOpenMetrics renders the same in the OpenMetrics 1.0 format, for
// scrapers that ask for OpenMetricsType.
func WriteOpenMetrics(w io.Writer, ms []Metric) {
	writeText(w, ms, true)
	_, _ = io.WriteString(w, "# EOF\n") // tells a complete exposition from one cut short
}

// OpenMetricsType is the content type of WriteOpenMetrics.
const OpenMetricsType = "application/openmetrics-text; version=1.0.0; charset=utf-8"

// helpEscaper escapes what OpenMetrics does not allow in a help text.
var helpEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)

func writeText(w io.Writer, ms []Metric, open bool) {
	kinds := [...]string{Sum: "counter", Gauge: "gauge", ExpHistogram: "summary"}
	for _, m := range ms {
		name := promName(m)
		family, help := name, m.Help
		if open {
			// The family of a counter is named without the suffix of its
			// samples, and a unit is declared, not only part of the name.
			family, help = strings.TrimSuffix(name, "_total"), helpEscaper.Replace(m.Help)
		}
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", family, help, family, kinds[m.Kind])
		if unit := promUnits[m.Unit]; open && unit != "" {
			fmt.Fprintf(w, "# UNIT %s %s\n", family, unit)
		}
		for _, p := range m.Points {
			l := promLabels(p.Attrs)
			if m.Kind == ExpHistogram {
				fmt.Fprintf(w, "%s_count%s %d\n%s_sum%s %g\n", name, l, p.Hist.Count, name, l, p.Hist.Sum)
			} else {
				fmt.Fprintf(w, "%s%s %d\n", name, l, p.Value)
			}
		}
	}
}

// promUnits are the UCUM units that Prometheus names carry.
var promUnits = map[string]string{"s": "seconds", "By": "bytes"}

func promName(m Metric) string {
	name := strings.ReplaceAll(m.Name, ".", "_")
	if unit := promUnits[m.Unit]; unit != "" {
		name += "_" + unit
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
