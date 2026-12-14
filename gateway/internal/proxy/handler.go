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
	"net/http"
	"strings"
	"time"

	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/audit"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/auth"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/config"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/dlp"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/mcp"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/opa"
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
	Config     config.Config
	Verifier   *auth.Verifier
	OPA        *opa.Client
	Pinner     *schema.Pinner
	Vault      *vault.Client
	Inspector  OutputInspector
	Audit      *audit.Logger
	HTTPClient *http.Client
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
	if deps.Config.MaxResponseBytes <= 0 {
		deps.Config.MaxResponseBytes = 256 * 1024
	}
	return &Handler{deps: deps}
}

func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", h.handleHealthz)
	mux.HandleFunc("/mcp/", h.handleMCP)
	return mux
}

func (h *Handler) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "k8s-mcp-gateway"})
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
		ev.LatencyMS.Total = time.Since(started).Milliseconds()
		h.deps.Audit.Log(ev)
	}()

	// 2026-07-28 stateless MCP Streamable HTTP rejects GET/DELETE with 405.
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		ev.StatusCode = http.StatusMethodNotAllowed
		ev.BlockReason = "method not allowed"
		writeError(w, http.StatusMethodNotAllowed, "only POST is supported by stateless MCP Streamable HTTP")
		return
	}

	upstream, ok := h.deps.Config.Upstreams[serverName]
	if !ok {
		ev.StatusCode = http.StatusNotFound
		ev.BlockReason = "unknown upstream server"
		writeError(w, http.StatusNotFound, fmt.Sprintf("unknown MCP server %q", serverName))
		return
	}

	identity, err := h.deps.Verifier.VerifyHeader(r.Header.Get("Authorization"))
	if err != nil {
		ev.StatusCode = http.StatusUnauthorized
		ev.BlockReason = "unauthorized"
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	ev.AgentSub = identity.Subject
	ev.AgentRole = identity.AgentRole

	reqBody, err := readCapped(r.Body, h.deps.Config.MaxResponseBytes)
	if err != nil {
		ev.StatusCode = http.StatusRequestEntityTooLarge
		ev.BlockReason = "request body too large"
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}

	parsed, err := mcp.ParseAndValidate(r.Header, reqBody)
	if err != nil {
		ev.StatusCode = http.StatusBadRequest
		ev.BlockReason = err.Error()
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ev.MCPMethod = parsed.RPC.Method
	ev.ToolName = parsed.ToolName
	ev.SchemaHash = h.deps.Pinner.Hash(serverName)

	if parsed.RPC.Method == "tools/call" {
		hash, err := h.deps.Pinner.CheckBeforeCall(r.Context(), serverName, upstream.URL, parsed.ToolName, parsed.Arguments)
		ev.SchemaHash = hash
		if err != nil {
			status := http.StatusForbidden
			if !errors.Is(err, schema.ErrSchemaMismatch) && !errors.Is(err, schema.ErrUnknownTool) && !errors.Is(err, schema.ErrMissingArg) {
				status = http.StatusServiceUnavailable
			}
			ev.StatusCode = status
			ev.BlockReason = err.Error()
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
	ev.LatencyMS.OPA = time.Since(opaStart).Milliseconds()
	if err != nil {
		ev.StatusCode = http.StatusServiceUnavailable
		ev.BlockReason = "opa evaluation failed closed"
		writeError(w, http.StatusServiceUnavailable, "policy engine unavailable")
		return
	}
	ev.OPADecisionID = decision.DecisionID
	ev.OPAAllow = decision.Allow
	if !decision.Allow {
		ev.StatusCode = http.StatusForbidden
		ev.BlockReason = decision.Reason
		writeError(w, http.StatusForbidden, "policy denied: "+decision.Reason)
		return
	}

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstream.URL, bytes.NewReader(parsed.RawBody))
	if err != nil {
		ev.StatusCode = http.StatusBadGateway
		ev.BlockReason = "upstream request build error"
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
			writeError(w, http.StatusServiceUnavailable, "credential broker unavailable")
			return
		}
		vaultStart := time.Now()
		creds, err := h.deps.Vault.GetDBCredentials(r.Context(), identity.AgentRole, upstream.VaultDBRole)
		ev.LatencyMS.Vault = time.Since(vaultStart).Milliseconds()
		if err != nil {
			ev.StatusCode = http.StatusServiceUnavailable
			ev.BlockReason = "vault credential fetch failed closed"
			writeError(w, http.StatusServiceUnavailable, "failed to acquire dynamic database credentials")
			return
		}
		ev.VaultLeaseID = creds.LeaseID
		upReq.Header.Set("X-Vault-DB-User", creds.Username)
		upReq.Header.Set("X-Vault-DB-Pass", creds.Password)
	}

	upStart := time.Now()
	upResp, err := h.deps.HTTPClient.Do(upReq)
	ev.LatencyMS.Upstream = time.Since(upStart).Milliseconds()
	if err != nil {
		ev.StatusCode = http.StatusBadGateway
		ev.BlockReason = "upstream unreachable"
		writeError(w, http.StatusBadGateway, "upstream MCP server unreachable")
		return
	}
	defer upResp.Body.Close()

	// Buffer the full response up to MaxResponseBytes so DLP and classification run before egress.
	respBody, err := readCapped(upResp.Body, h.deps.Config.MaxResponseBytes)
	if err != nil {
		ev.StatusCode = http.StatusBadGateway
		ev.BlockReason = "upstream response exceeded buffer cap"
		writeError(w, http.StatusBadGateway, "upstream response exceeded inspection size limit")
		return
	}

	if parsed.RPC.Method == "tools/list" && upResp.StatusCode == http.StatusOK {
		hash, err := h.deps.Pinner.VerifyToolsListResponse(serverName, respBody)
		ev.SchemaHash = hash
		if err != nil {
			ev.StatusCode = http.StatusForbidden
			ev.BlockReason = err.Error()
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
	}

	if upstream.InspectOutput && parsed.RPC.Method == "tools/call" && h.deps.Inspector != nil {
		clsStart := time.Now()
		insp, err := h.deps.Inspector.Inspect(r.Context(), respBody)
		ev.LatencyMS.Classifier = time.Since(clsStart).Milliseconds()
		if err != nil {
			ev.ClassifierAction = "quarantine_error"
			ev.StatusCode = http.StatusUnprocessableEntity
			ev.BlockReason = "semantic inspector failed closed"
			writeError(w, http.StatusUnprocessableEntity, "tool output quarantined: semantic inspection unavailable")
			return
		}
		ev.ClassifierScore = insp.Score
		ev.ClassifierAction = insp.Action
		if !insp.Allow {
			ev.StatusCode = http.StatusUnprocessableEntity
			ev.BlockReason = insp.Reason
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
