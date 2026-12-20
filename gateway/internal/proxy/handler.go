package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/audit"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/auth"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/config"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/dlp"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/mcp"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/metrics"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/opa"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/ratelimit"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/schema"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/vault"
)

type OutputInspection struct {
	Allow  bool
	Score  float64
	Action string
	Reason string
}

type OutputInspector interface {
	Inspect(ctx context.Context, payload []byte) (OutputInspection, error)
}

type Dependencies struct {
	Config      config.Config
	Verifier    *auth.Verifier
	OPA         *opa.Client
	Pinner      *schema.Pinner
	Vault       *vault.Client
	Inspector   OutputInspector
	RateLimiter ratelimit.Limiter
	Metrics     *metrics.Collector
	Audit       *audit.Logger
	HTTPClient  *http.Client
}

type Handler struct {
	deps Dependencies
}

func NewHandler(deps Dependencies) *Handler {
	if deps.HTTPClient == nil {
		deps.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if deps.Audit == nil {
		deps.Audit = audit.NewLogger(nil)
	}
	if deps.Metrics == nil {
		deps.Metrics = metrics.NewCollector()
	}
	if deps.Config.MaxResponseBytes <= 0 {
		deps.Config.MaxResponseBytes = 256 * 1024
	}
	return &Handler{deps: deps}
}

func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", h.handleHealthz)
	mux.Handle("/metrics", h.deps.Metrics.Handler())
	mux.HandleFunc("/api/status", h.handleStatus)
	mux.HandleFunc("/api/audit/events", h.handleAuditEvents)
	mux.HandleFunc("/api/audit/stream", h.handleAuditStream)
	if h.deps.Config.EnableDemoAPI {
		mux.HandleFunc("/api/demo/token", h.handleDemoToken)
	}
	mux.HandleFunc("/mcp/", h.handleMCP)
	return mux
}

func (h *Handler) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "k8s-mcp-gateway"})
}

func (h *Handler) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"service":           "k8s-mcp-gateway",
		"protocol_version":  "2026-07-28",
		"rate_limit_active": h.deps.RateLimiter != nil,
		"rate_limit_max":    h.deps.Config.RateLimitMax,
		"rate_limit_window": h.deps.Config.RateLimitWindow.String(),
		"classifier_active": h.deps.Inspector != nil,
		"demo_api_enabled":  h.deps.Config.EnableDemoAPI,
		"servers":           h.deps.Pinner.Status(),
	})
}

func (h *Handler) handleAuditEvents(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 250 {
			limit = n
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events": h.deps.Audit.Recent(limit),
	})
}

func (h *Handler) handleAuditStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch, cancel := h.deps.Audit.Subscribe()
	defer cancel()

	// Emit a keepalive comment immediately so proxies flush headers cleanly.
	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			encoded, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(w, "data: %s\n\n", encoded)
			flusher.Flush()
		}
	}
}

func (h *Handler) handleDemoToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Role    string `json:"role"`
		Subject string `json:"subject"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json payload")
		return
	}
	if req.Role == "" {
		req.Role = "support-agent"
	}
	if req.Subject == "" {
		req.Subject = "system:serviceaccount:mcp-agents:" + req.Role
	}
	token, err := h.deps.Verifier.MintToken(req.Subject, req.Role, 5*time.Minute)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to mint demo token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"token":   token,
		"subject": req.Subject,
		"role":    req.Role,
	})
}

func (h *Handler) handleMCP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	serverName := strings.TrimPrefix(r.URL.Path, "/mcp/")
	serverName = strings.Trim(serverName, "/")

	ev := audit.Event{
		RequestID:    newRequestID(),
		TargetServer: serverName,
	}
	defer func() {
		totalDur := time.Since(started)
		ev.LatencyMS.Total = totalDur.Milliseconds()
		h.deps.Audit.Log(ev)
		h.deps.Metrics.ObserveRequest(
			ev.TargetServer,
			ev.AgentRole,
			ev.MCPMethod,
			ev.ToolName,
			ev.StatusCode,
			totalDur.Seconds(),
		)
		if ev.BlockLayer != "" {
			h.deps.Metrics.IncBlock(ev.TargetServer, ev.BlockLayer)
		}
	}()

	// 2026-07-28 stateless MCP Streamable HTTP rejects GET/DELETE with 405.
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		ev.StatusCode = http.StatusMethodNotAllowed
		ev.BlockReason = "method not allowed"
		ev.BlockLayer = "wire"
		writeError(w, http.StatusMethodNotAllowed, "only POST is supported by stateless MCP Streamable HTTP")
		return
	}

	upstream, ok := h.deps.Config.Upstreams[serverName]
	if !ok {
		ev.StatusCode = http.StatusNotFound
		ev.BlockReason = "unknown upstream server"
		ev.BlockLayer = "wire"
		writeError(w, http.StatusNotFound, fmt.Sprintf("unknown MCP server %q", serverName))
		return
	}

	identity, err := h.deps.Verifier.VerifyHeader(r.Header.Get("Authorization"))
	if err != nil {
		ev.StatusCode = http.StatusUnauthorized
		ev.BlockReason = "unauthorized"
		ev.BlockLayer = "auth"
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	ev.AgentSub = identity.Subject
	ev.AgentRole = identity.AgentRole

	reqBody, err := readCapped(r.Body, h.deps.Config.MaxResponseBytes)
	if err != nil {
		ev.StatusCode = http.StatusRequestEntityTooLarge
		ev.BlockReason = "request body too large"
		ev.BlockLayer = "wire"
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}

	parsed, err := mcp.ParseAndValidate(r.Header, reqBody)
	if err != nil {
		ev.StatusCode = http.StatusBadRequest
		ev.BlockReason = err.Error()
		ev.BlockLayer = "wire"
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ev.MCPMethod = parsed.RPC.Method
	ev.ToolName = parsed.ToolName
	ev.SchemaHash = h.deps.Pinner.Hash(serverName)

	if h.deps.RateLimiter != nil {
		rlStart := time.Now()
		rlKey := fmt.Sprintf("%s:%s:%s", identity.Subject, serverName, parsed.RPC.Method)
		if parsed.ToolName != "" {
			rlKey = fmt.Sprintf("%s:%s:%s", identity.Subject, serverName, parsed.ToolName)
		}
		rlRes, err := h.deps.RateLimiter.Allow(r.Context(), rlKey)
		rlDur := time.Since(rlStart)
		ev.LatencyMS.RateLimit = rlDur.Milliseconds()
		h.deps.Metrics.ObserveStage("ratelimit", rlDur.Seconds())
		if err != nil {
			ev.StatusCode = http.StatusServiceUnavailable
			ev.BlockReason = "redis rate limiter failed closed"
			ev.BlockLayer = "ratelimit"
			writeError(w, http.StatusServiceUnavailable, "rate limiter unavailable")
			return
		}
		w.Header().Set("X-RateLimit-Limit", strconv.Itoa(rlRes.Limit))
		w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(rlRes.Remaining))
		if !rlRes.Allowed {
			retrySec := int(math.Ceil(rlRes.RetryAfter.Seconds()))
			if retrySec < 1 {
				retrySec = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(retrySec))
			ev.RateLimited = true
			ev.StatusCode = http.StatusTooManyRequests
			ev.BlockReason = "distributed rate limit exceeded"
			ev.BlockLayer = "ratelimit"
			h.deps.Metrics.IncRateLimitRejection(serverName, identity.AgentRole)
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
	}

	if parsed.RPC.Method == "tools/call" {
		hash, err := h.deps.Pinner.CheckBeforeCall(r.Context(), serverName, upstream.URL, parsed.ToolName, parsed.Arguments)
		ev.SchemaHash = hash
		if err != nil {
			status := http.StatusForbidden
			if errors.Is(err, schema.ErrSchemaMismatch) {
				h.deps.Metrics.SetSchemaQuarantined(serverName, true)
			} else if !errors.Is(err, schema.ErrUnknownTool) && !errors.Is(err, schema.ErrMissingArg) {
				status = http.StatusServiceUnavailable
			}
			ev.StatusCode = status
			ev.BlockReason = err.Error()
			ev.BlockLayer = "schema"
			writeError(w, status, err.Error())
			return
		}
	}

	opaStart := time.Now()
	decision, err := h.deps.OPA.Evaluate(r.Context(), opa.Input{
		AgentSub:     identity.Subject,
		AgentRole:    identity.AgentRole,
		TargetServer: serverName,
		MCPMethod:    parsed.RPC.Method,
		ToolName:     parsed.ToolName,
		Arguments:    parsed.Arguments,
	})
	opaDur := time.Since(opaStart)
	ev.LatencyMS.OPA = opaDur.Milliseconds()
	h.deps.Metrics.ObserveStage("opa", opaDur.Seconds())
	if err != nil {
		ev.StatusCode = http.StatusServiceUnavailable
		ev.BlockReason = "opa evaluation failed closed"
		ev.BlockLayer = "opa"
		writeError(w, http.StatusServiceUnavailable, "policy engine unavailable")
		return
	}
	ev.OPADecisionID = decision.DecisionID
	ev.OPAAllow = decision.Allow
	if !decision.Allow {
		ev.StatusCode = http.StatusForbidden
		ev.BlockReason = decision.Reason
		ev.BlockLayer = "opa"
		writeError(w, http.StatusForbidden, "policy denied: "+decision.Reason)
		return
	}

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstream.URL, bytes.NewReader(parsed.RawBody))
	if err != nil {
		ev.StatusCode = http.StatusBadGateway
		ev.BlockReason = "upstream request build error"
		ev.BlockLayer = "upstream"
		writeError(w, http.StatusBadGateway, "failed to prepare upstream request")
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("Accept", "application/json, text/event-stream")
	if parsed.ProtocolVersion != "" {
		upReq.Header.Set("MCP-Protocol-Version", parsed.ProtocolVersion)
		upReq.Header.Set("Mcp-Method", parsed.RPC.Method)
		if parsed.ToolName != "" {
			upReq.Header.Set("Mcp-Name", parsed.ToolName)
		}
	}
	if h.deps.Config.GatewaySharedToken != "" {
		upReq.Header.Set("X-Gateway-Token", h.deps.Config.GatewaySharedToken)
	}

	if upstream.RequiresVault && parsed.RPC.Method == "tools/call" {
		if h.deps.Vault == nil {
			ev.StatusCode = http.StatusServiceUnavailable
			ev.BlockReason = "vault client unconfigured"
			ev.BlockLayer = "vault"
			writeError(w, http.StatusServiceUnavailable, "credential broker unavailable")
			return
		}
		vaultStart := time.Now()
		creds, err := h.deps.Vault.GetDBCredentials(r.Context(), identity.AgentRole, upstream.VaultDBRole)
		vaultDur := time.Since(vaultStart)
		ev.LatencyMS.Vault = vaultDur.Milliseconds()
		h.deps.Metrics.ObserveStage("vault", vaultDur.Seconds())
		if err != nil {
			ev.StatusCode = http.StatusServiceUnavailable
			ev.BlockReason = "vault credential fetch failed closed"
			ev.BlockLayer = "vault"
			writeError(w, http.StatusServiceUnavailable, "failed to acquire dynamic database credentials")
			return
		}
		ev.VaultLeaseID = creds.LeaseID
		upReq.Header.Set("X-Vault-DB-User", creds.Username)
		upReq.Header.Set("X-Vault-DB-Pass", creds.Password)
	}

	upStart := time.Now()
	upResp, err := h.deps.HTTPClient.Do(upReq)
	upDur := time.Since(upStart)
	ev.LatencyMS.Upstream = upDur.Milliseconds()
	h.deps.Metrics.ObserveStage("upstream", upDur.Seconds())
	if err != nil {
		ev.StatusCode = http.StatusBadGateway
		ev.BlockReason = "upstream unreachable"
		ev.BlockLayer = "upstream"
		writeError(w, http.StatusBadGateway, "upstream MCP server unreachable")
		return
	}
	defer upResp.Body.Close()

	// Buffer the full response up to MaxResponseBytes so DLP and classification run before egress.
	respBody, err := readCapped(upResp.Body, h.deps.Config.MaxResponseBytes)
	if err != nil {
		ev.StatusCode = http.StatusBadGateway
		ev.BlockReason = "upstream response exceeded buffer cap"
		ev.BlockLayer = "upstream"
		writeError(w, http.StatusBadGateway, "upstream response exceeded inspection size limit")
		return
	}

	if parsed.RPC.Method == "tools/list" && upResp.StatusCode == http.StatusOK {
		hash, err := h.deps.Pinner.VerifyToolsListResponse(serverName, respBody)
		ev.SchemaHash = hash
		if err != nil {
			h.deps.Metrics.SetSchemaQuarantined(serverName, true)
			ev.StatusCode = http.StatusForbidden
			ev.BlockReason = err.Error()
			ev.BlockLayer = "schema"
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
	}

	if upstream.InspectOutput && parsed.RPC.Method == "tools/call" && h.deps.Inspector != nil {
		clsStart := time.Now()
		insp, err := h.deps.Inspector.Inspect(r.Context(), respBody)
		clsDur := time.Since(clsStart)
		ev.LatencyMS.Classifier = clsDur.Milliseconds()
		h.deps.Metrics.ObserveStage("classifier", clsDur.Seconds())
		if err != nil {
			ev.ClassifierAction = "quarantine_error"
			ev.StatusCode = http.StatusUnprocessableEntity
			ev.BlockReason = "semantic inspector failed closed"
			ev.BlockLayer = "classifier"
			writeError(w, http.StatusUnprocessableEntity, "tool output quarantined: semantic inspection unavailable")
			return
		}
		ev.ClassifierScore = insp.Score
		ev.ClassifierAction = insp.Action
		if !insp.Allow {
			ev.StatusCode = http.StatusUnprocessableEntity
			ev.BlockReason = insp.Reason
			ev.BlockLayer = "classifier"
			writeError(w, http.StatusUnprocessableEntity, "tool output quarantined: "+insp.Reason)
			return
		}
	}

	var activeSecrets []string
	if h.deps.Vault != nil {
		activeSecrets = h.deps.Vault.ActivePasswords()
	}
	scrubbed, redacted := dlp.Scrub(respBody, activeSecrets)
	ev.DLPRedacted = redacted
	if redacted {
		h.deps.Metrics.IncDLPRedaction(serverName)
	}

	contentType := upResp.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/json"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Request-Id", ev.RequestID)
	ev.StatusCode = upResp.StatusCode
	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(scrubbed)
}

func readCapped(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("payload exceeded %d byte limit", limit)
	}
	return data, nil
}

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "req_" + hex.EncodeToString(b[:])
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"jsonrpc": "2.0",
		"error": map[string]any{
			"code":    -32000 - status,
			"message": msg,
		},
	})
}
