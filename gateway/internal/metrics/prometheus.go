package metrics

import (
	"net/http"
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Collector struct {
	registry            *prometheus.Registry
	requestsTotal       *prometheus.CounterVec
	blocksTotal         *prometheus.CounterVec
	stageDuration       *prometheus.HistogramVec
	dlpRedactionsTotal  *prometheus.CounterVec
	schemaQuarantined   *prometheus.GaugeVec
	rateLimitRejections *prometheus.CounterVec
}

func NewCollector() *Collector {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	c := &Collector{
		registry: reg,
		requestsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "mcp_gateway_requests_total",
				Help: "Total MCP requests processed by the gateway.",
			},
			[]string{"server", "role", "method", "tool", "status"},
		),
		blocksTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "mcp_gateway_blocks_total",
				Help: "Total MCP requests blocked by enforcement layer.",
			},
			[]string{"server", "layer"},
		),
		stageDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "mcp_gateway_stage_duration_seconds",
				Help:    "Duration of gateway processing stages in seconds.",
				Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.08, 0.12, 0.25, 0.5, 1.0},
			},
			[]string{"stage"},
		),
		dlpRedactionsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "mcp_gateway_dlp_redactions_total",
				Help: "Total responses where DLP scrubbed canaries or credentials.",
			},
			[]string{"server"},
		),
		schemaQuarantined: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "mcp_gateway_schema_quarantined",
				Help: "Whether an upstream MCP server is quarantined due to a schema hash mismatch (1=quarantined).",
			},
			[]string{"server"},
		),
		rateLimitRejections: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "mcp_gateway_ratelimit_rejections_total",
				Help: "Total requests rejected by Redis distributed rate limiting.",
			},
			[]string{"server", "role"},
		),
	}

	reg.MustRegister(
		c.requestsTotal,
		c.blocksTotal,
		c.stageDuration,
		c.dlpRedactionsTotal,
		c.schemaQuarantined,
		c.rateLimitRejections,
	)
	return c
}

func (c *Collector) Handler() http.Handler {
	return promhttp.HandlerFor(c.registry, promhttp.HandlerOpts{})
}

func (c *Collector) ObserveRequest(server, role, method, tool string, statusCode int, totalSeconds float64) {
	c.requestsTotal.WithLabelValues(server, role, method, tool, strconv.Itoa(statusCode)).Inc()
	c.stageDuration.WithLabelValues("total").Observe(totalSeconds)
}

func (c *Collector) ObserveStage(stage string, seconds float64) {
	if seconds > 0 {
		c.stageDuration.WithLabelValues(stage).Observe(seconds)
	}
}

func (c *Collector) IncBlock(server, layer string) {
	c.blocksTotal.WithLabelValues(server, layer).Inc()
}

func (c *Collector) IncDLPRedaction(server string) {
	c.dlpRedactionsTotal.WithLabelValues(server).Inc()
}

func (c *Collector) IncRateLimitRejection(server, role string) {
	c.rateLimitRejections.WithLabelValues(server, role).Inc()
}

func (c *Collector) SetSchemaQuarantined(server string, quarantined bool) {
	v := 0.0
	if quarantined {
		v = 1.0
	}
	c.schemaQuarantined.WithLabelValues(server).Set(v)
}
