package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCollectorExposesPrometheusMetrics(t *testing.T) {
	c := NewCollector()
	c.ObserveRequest("tickets", "support-agent", "tools/call", "get_ticket", 422, 0.042)
	c.ObserveStage("classifier", 0.035)
	c.IncBlock("tickets", "classifier")
	c.IncDLPRedaction("customers-db")
	c.IncRateLimitRejection("tickets", "support-agent")
	c.SetSchemaQuarantined("utils", true)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	c.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"mcp_gateway_requests_total",
		"mcp_gateway_blocks_total",
		"mcp_gateway_stage_duration_seconds_bucket",
		"mcp_gateway_dlp_redactions_total",
		"mcp_gateway_ratelimit_rejections_total",
		"mcp_gateway_schema_quarantined",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected %q in /metrics output", want)
		}
	}
}
