package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"
)

// Exporter pushes metrics to an OTLP/HTTP endpoint (for example an
// OpenTelemetry Collector on :4318) with the JSON encoding.
//
// Points are cumulative, so a failed export loses nothing: the next one
// carries the full totals. Failures are not retried and are logged at most
// once a minute, so a dead collector can neither stall nor flood gslbd.
type Exporter struct {
	URL      string // e.g. http://collector:4318/v1/metrics
	Interval time.Duration
	Gather   func() []Metric
	Resource []Attr
	Start    time.Time // process start: the cumulative start time
	Log      *slog.Logger
	Client   *http.Client

	lastErr time.Time
}

// Run exports every Interval until ctx ends, then exports once more.
func (e *Exporter) Run(ctx context.Context) {
	t := time.NewTicker(e.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			flush, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			e.report(e.Export(flush))
			cancel()
			return
		case <-t.C:
			e.report(e.Export(ctx))
		}
	}
}

func (e *Exporter) report(err error) {
	if err == nil || time.Since(e.lastErr) < time.Minute {
		return
	}
	e.lastErr = time.Now()
	e.Log.Warn("otlp metrics export failed; totals catch up on the next success", "url", e.URL, "err", err)
}

// Export sends one request.
func (e *Exporter) Export(ctx context.Context) error {
	body, err := EncodeOTLP(e.Gather(), e.Resource, e.Start, time.Now())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := e.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// OTLP JSON encoding (opentelemetry-proto, ExportMetricsServiceRequest):
// lowerCamelCase field names, 64-bit integers as decimal strings, enums as
// integers.
const temporalityCumulative = 2

type (
	otlpRequest struct {
		ResourceMetrics []otlpResourceMetrics `json:"resourceMetrics"`
	}
	otlpResourceMetrics struct {
		Resource     otlpResource       `json:"resource"`
		ScopeMetrics []otlpScopeMetrics `json:"scopeMetrics"`
	}
	otlpResource struct {
		Attributes []otlpKV `json:"attributes"`
	}
	otlpKV struct {
		Key   string       `json:"key"`
		Value otlpAnyValue `json:"value"`
	}
	otlpAnyValue struct {
		StringValue string `json:"stringValue"`
	}
	otlpScopeMetrics struct {
		Scope   otlpScope    `json:"scope"`
		Metrics []otlpMetric `json:"metrics"`
	}
	otlpScope struct {
		Name string `json:"name"`
	}
	otlpMetric struct {
		Name                 string         `json:"name"`
		Description          string         `json:"description,omitempty"`
		Unit                 string         `json:"unit,omitempty"`
		Sum                  *otlpSum       `json:"sum,omitempty"`
		Gauge                *otlpGauge     `json:"gauge,omitempty"`
		ExponentialHistogram *otlpHistogram `json:"exponentialHistogram,omitempty"`
	}
	otlpSum struct {
		DataPoints             []otlpNumber `json:"dataPoints"`
		AggregationTemporality int          `json:"aggregationTemporality"`
		IsMonotonic            bool         `json:"isMonotonic"`
	}
	otlpGauge struct {
		DataPoints []otlpNumber `json:"dataPoints"`
	}
	otlpNumber struct {
		Attributes        []otlpKV `json:"attributes,omitempty"`
		StartTimeUnixNano u64      `json:"startTimeUnixNano,omitempty"`
		TimeUnixNano      u64      `json:"timeUnixNano"`
		AsInt             i64      `json:"asInt"`
	}
	otlpHistogram struct {
		DataPoints             []otlpExpPoint `json:"dataPoints"`
		AggregationTemporality int            `json:"aggregationTemporality"`
	}
	otlpExpPoint struct {
		Attributes        []otlpKV    `json:"attributes,omitempty"`
		StartTimeUnixNano u64         `json:"startTimeUnixNano"`
		TimeUnixNano      u64         `json:"timeUnixNano"`
		Count             u64         `json:"count"`
		Sum               float64     `json:"sum"`
		Scale             int32       `json:"scale"`
		ZeroCount         u64         `json:"zeroCount"`
		Positive          otlpBuckets `json:"positive"`
	}
	otlpBuckets struct {
		Offset       int32 `json:"offset"`
		BucketCounts []u64 `json:"bucketCounts"`
	}
)

// u64 and i64 encode as JSON strings, as protobuf JSON requires for 64-bit
// integers.
type (
	u64 uint64
	i64 int64
)

func (v u64) MarshalJSON() ([]byte, error) {
	return strconv.AppendQuote(nil, strconv.FormatUint(uint64(v), 10)), nil
}

func (v i64) MarshalJSON() ([]byte, error) {
	return strconv.AppendQuote(nil, strconv.FormatInt(int64(v), 10)), nil
}

func kvs(attrs []Attr) []otlpKV {
	out := make([]otlpKV, 0, len(attrs))
	for _, a := range attrs {
		out = append(out, otlpKV{Key: a.Key, Value: otlpAnyValue{StringValue: a.Value}})
	}
	return out
}

// EncodeOTLP renders metrics as an OTLP/JSON ExportMetricsServiceRequest.
func EncodeOTLP(ms []Metric, resource []Attr, start, now time.Time) ([]byte, error) {
	st, ts := u64(start.UnixNano()), u64(now.UnixNano()) //nolint:gosec // post-1970
	scope := otlpScopeMetrics{Scope: otlpScope{Name: "cng-gslb"}}
	for _, m := range ms {
		om := otlpMetric{Name: m.Name, Description: m.Help, Unit: m.Unit}
		switch m.Kind {
		case Sum, Gauge:
			pts := make([]otlpNumber, 0, len(m.Points))
			for _, p := range m.Points {
				n := otlpNumber{Attributes: kvs(p.Attrs), TimeUnixNano: ts, AsInt: i64(p.Value)}
				if m.Kind == Sum {
					n.StartTimeUnixNano = st
				}
				pts = append(pts, n)
			}
			if m.Kind == Sum {
				om.Sum = &otlpSum{DataPoints: pts, AggregationTemporality: temporalityCumulative, IsMonotonic: true}
			} else {
				om.Gauge = &otlpGauge{DataPoints: pts}
			}
		case ExpHistogram:
			h := &otlpHistogram{AggregationTemporality: temporalityCumulative}
			for _, p := range m.Points {
				counts := make([]u64, len(p.Hist.Buckets))
				for i, c := range p.Hist.Buckets {
					counts[i] = u64(c)
				}
				h.DataPoints = append(h.DataPoints, otlpExpPoint{
					Attributes: kvs(p.Attrs), StartTimeUnixNano: st, TimeUnixNano: ts,
					Count: u64(p.Hist.Count), Sum: p.Hist.Sum, Scale: p.Hist.Scale, ZeroCount: u64(p.Hist.Zero),
					Positive: otlpBuckets{Offset: p.Hist.Offset, BucketCounts: counts},
				})
			}
			om.ExponentialHistogram = h
		}
		scope.Metrics = append(scope.Metrics, om)
	}
	return json.Marshal(otlpRequest{ResourceMetrics: []otlpResourceMetrics{{
		Resource:     otlpResource{Attributes: kvs(resource)},
		ScopeMetrics: []otlpScopeMetrics{scope},
	}}})
}
