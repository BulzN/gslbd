package telemetry

import (
	"fmt"

	colmetricpb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// validateOTLP strictly decodes an OTLP/JSON metrics request with the
// official protobuf definitions (unknown fields are errors).
func validateOTLP(body []byte) error {
	var req colmetricpb.ExportMetricsServiceRequest
	if err := protojson.Unmarshal(body, &req); err != nil {
		return fmt.Errorf("not a valid OTLP ExportMetricsServiceRequest: %w", err)
	}
	ms := req.GetResourceMetrics()[0].GetScopeMetrics()[0].GetMetrics()
	if len(ms) == 0 {
		return fmt.Errorf("no metrics")
	}
	for _, m := range ms {
		if h := m.GetExponentialHistogram(); h != nil {
			for _, p := range h.GetDataPoints() {
				var n uint64
				for _, c := range p.GetPositive().GetBucketCounts() {
					n += c
				}
				if n+p.GetZeroCount() != p.GetCount() {
					return fmt.Errorf("%s: buckets %d + zero %d != count %d", m.GetName(), n, p.GetZeroCount(), p.GetCount())
				}
			}
		}
		if s := m.GetSum(); s != nil && (!s.GetIsMonotonic() || s.GetAggregationTemporality() != 2) {
			return fmt.Errorf("%s: sum must be monotonic and cumulative", m.GetName())
		}
	}
	return nil
}
