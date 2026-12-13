package audit

import (
	"io"
	"log/slog"
	"os"
)

type LatencyBreakdown struct {
	Total      int64 `json:"total"`
	OPA        int64 `json:"opa"`
	Vault      int64 `json:"vault"`
	Upstream   int64 `json:"upstream"`
	Classifier int64 `json:"classifier"`
}

type Event struct {
	RequestID        string           `json:"request_id"`
	AgentSub         string           `json:"agent_sub"`
	AgentRole        string           `json:"agent_role"`
	TargetServer     string           `json:"target_server"`
	MCPMethod        string           `json:"mcp_method"`
	ToolName         string           `json:"tool_name,omitempty"`
	SchemaHash       string           `json:"schema_hash,omitempty"`
	OPADecisionID    string           `json:"opa_decision_id,omitempty"`
	OPAAllow         bool             `json:"opa_allow"`
	VaultLeaseID     string           `json:"vault_lease_id,omitempty"`
	ClassifierScore  float64          `json:"classifier_score"`
	ClassifierAction string           `json:"classifier_action,omitempty"`
	DLPRedacted      bool             `json:"dlp_redacted"`
	StatusCode       int              `json:"status_code"`
	BlockReason      string           `json:"block_reason,omitempty"`
	LatencyMS        LatencyBreakdown `json:"latency_ms"`
}

type Logger struct {
	inner *slog.Logger
}

func NewLogger(w io.Writer) *Logger {
	if w == nil {
		w = os.Stdout
	}
	return &Logger{
		inner: slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo})),
	}
}

func (l *Logger) Log(ev Event) {
	l.inner.Info("mcp_gateway_request",
		slog.String("request_id", ev.RequestID),
		slog.String("agent_sub", ev.AgentSub),
		slog.String("agent_role", ev.AgentRole),
		slog.String("target_server", ev.TargetServer),
		slog.String("mcp_method", ev.MCPMethod),
		slog.String("tool_name", ev.ToolName),
		slog.String("schema_hash", ev.SchemaHash),
		slog.String("opa_decision_id", ev.OPADecisionID),
		slog.Bool("opa_allow", ev.OPAAllow),
		slog.String("vault_lease_id", ev.VaultLeaseID),
		slog.Float64("classifier_score", ev.ClassifierScore),
		slog.String("classifier_action", ev.ClassifierAction),
		slog.Bool("dlp_redacted", ev.DLPRedacted),
		slog.Int("status_code", ev.StatusCode),
		slog.String("block_reason", ev.BlockReason),
		slog.Any("latency_ms", ev.LatencyMS),
	)
}
