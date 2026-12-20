package audit

import (
	"io"
	"log/slog"
	"os"
	"sync"
	"time"
)

type LatencyBreakdown struct {
	Total      int64 `json:"total"`
	OPA        int64 `json:"opa"`
	Vault      int64 `json:"vault"`
	Upstream   int64 `json:"upstream"`
	Classifier int64 `json:"classifier"`
	RateLimit  int64 `json:"ratelimit"`
}

type Event struct {
	Timestamp        string           `json:"timestamp"`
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
	RateLimited      bool             `json:"rate_limited"`
	StatusCode       int              `json:"status_code"`
	BlockReason      string           `json:"block_reason,omitempty"`
	BlockLayer       string           `json:"block_layer,omitempty"`
	LatencyMS        LatencyBreakdown `json:"latency_ms"`
}

const defaultBufferCapacity = 250

type Logger struct {
	inner *slog.Logger

	mu          sync.RWMutex
	ring        []Event
	capacity    int
	subscribers map[chan Event]struct{}
}

func NewLogger(w io.Writer) *Logger {
	if w == nil {
		w = os.Stdout
	}
	return &Logger{
		inner:       slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo})),
		ring:        make([]Event, 0, defaultBufferCapacity),
		capacity:    defaultBufferCapacity,
		subscribers: make(map[chan Event]struct{}),
	}
}

func (l *Logger) Log(ev Event) {
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}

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
		slog.Bool("rate_limited", ev.RateLimited),
		slog.Int("status_code", ev.StatusCode),
		slog.String("block_reason", ev.BlockReason),
		slog.String("block_layer", ev.BlockLayer),
		slog.Any("latency_ms", ev.LatencyMS),
	)

	// Keep an in-memory ring buffer and broadcast over SSE so the UI needs no ELK/Loki backend.
	l.mu.Lock()
	if len(l.ring) >= l.capacity {
		copy(l.ring, l.ring[1:])
		l.ring[len(l.ring)-1] = ev
	} else {
		l.ring = append(l.ring, ev)
	}
	for ch := range l.subscribers {
		select {
		case ch <- ev:
		default:
		}
	}
	l.mu.Unlock()
}

func (l *Logger) Recent(limit int) []Event {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if limit <= 0 || limit > len(l.ring) {
		limit = len(l.ring)
	}
	out := make([]Event, limit)
	// Return newest events first for the console audit feed.
	for i := 0; i < limit; i++ {
		out[i] = l.ring[len(l.ring)-1-i]
	}
	return out
}

func (l *Logger) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 32)
	l.mu.Lock()
	l.subscribers[ch] = struct{}{}
	l.mu.Unlock()

	cancel := func() {
		l.mu.Lock()
		if _, ok := l.subscribers[ch]; ok {
			delete(l.subscribers, ch)
			close(ch)
		}
		l.mu.Unlock()
	}
	return ch, cancel
}
