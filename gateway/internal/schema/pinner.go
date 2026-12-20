package schema

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"
)

var (
	ErrUnpinnedServer = errors.New("server tool schema is not pinned")
	ErrSchemaMismatch = errors.New("tool schema hash mismatch detected (possible rug-pull)")
	ErrUnknownTool    = errors.New("tool not present in pinned manifest")
	ErrMissingArg     = errors.New("missing required tool argument")
)

type ToolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Raw         json.RawMessage `json:"-"`
}

type pinnedServer struct {
	hash         string
	tools        map[string][]string // tool name -> required argument keys
	lastVerified time.Time
	quarantined  bool
}

type Pinner struct {
	mu            sync.RWMutex
	servers       map[string]*pinnedServer
	checkInterval time.Duration
	httpClient    *http.Client
}

func NewPinner(checkInterval time.Duration, timeout time.Duration) *Pinner {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &Pinner{
		servers:       make(map[string]*pinnedServer),
		checkInterval: checkInterval,
		httpClient:    &http.Client{Timeout: timeout},
	}
}

func (p *Pinner) PinServer(ctx context.Context, serverName, upstreamURL string) (string, error) {
	body, err := p.fetchToolsList(ctx, upstreamURL)
	if err != nil {
		return "", err
	}
	hash, requiredByTool, err := CanonicalHashAndSchema(body)
	if err != nil {
		return "", fmt.Errorf("canonicalize %s tools/list: %w", serverName, err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.servers[serverName] = &pinnedServer{
		hash:         hash,
		tools:        requiredByTool,
		lastVerified: time.Now(),
	}
	return hash, nil
}

type ServerStatus struct {
	Server       string   `json:"server"`
	SchemaHash   string   `json:"schema_hash"`
	Quarantined  bool     `json:"quarantined"`
	Tools        []string `json:"tools"`
	LastVerified string   `json:"last_verified"`
}

func (p *Pinner) Hash(serverName string) string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if s, ok := p.servers[serverName]; ok {
		return s.hash
	}
	return ""
}

func (p *Pinner) Status() []ServerStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]ServerStatus, 0, len(p.servers))
	for name, s := range p.servers {
		tools := make([]string, 0, len(s.tools))
		for toolName := range s.tools {
			tools = append(tools, toolName)
		}
		sort.Strings(tools)
		out = append(out, ServerStatus{
			Server:       name,
			SchemaHash:   s.hash,
			Quarantined:  s.quarantined,
			Tools:        tools,
			LastVerified: s.lastVerified.UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Server < out[j].Server })
	return out
}

func (p *Pinner) VerifyToolsListResponse(serverName string, respBody []byte) (string, error) {
	hash, _, err := CanonicalHashAndSchema(respBody)
	if err != nil {
		return "", fmt.Errorf("parse tools/list response for %s: %w", serverName, err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	pinned, ok := p.servers[serverName]
	if !ok {
		return "", ErrUnpinnedServer
	}
	if pinned.quarantined || hash != pinned.hash {
		pinned.quarantined = true
		return hash, fmt.Errorf("%w: pinned=%s observed=%s", ErrSchemaMismatch, pinned.hash, hash)
	}
	pinned.lastVerified = time.Now()
	return hash, nil
}

func (p *Pinner) CheckBeforeCall(ctx context.Context, serverName, upstreamURL, toolName string, args map[string]any) (string, error) {
	p.mu.RLock()
	pinned, ok := p.servers[serverName]
	if !ok {
		p.mu.RUnlock()
		return "", ErrUnpinnedServer
	}
	if pinned.quarantined {
		h := pinned.hash
		p.mu.RUnlock()
		return h, ErrSchemaMismatch
	}
	needsRefresh := p.checkInterval == 0 || time.Since(pinned.lastVerified) >= p.checkInterval
	requiredArgs, toolExists := pinned.tools[toolName]
	pinnedHash := pinned.hash
	p.mu.RUnlock()

	if needsRefresh {
		body, err := p.fetchToolsList(ctx, upstreamURL)
		if err != nil {
			return pinnedHash, fmt.Errorf("refresh schema for %s: %w", serverName, err)
		}
		if _, err := p.VerifyToolsListResponse(serverName, body); err != nil {
			return pinnedHash, err
		}
	}

	if !toolExists {
		return pinnedHash, fmt.Errorf("%w: %s", ErrUnknownTool, toolName)
	}
	for _, reqKey := range requiredArgs {
		if _, present := args[reqKey]; !present {
			return pinnedHash, fmt.Errorf("%w: %s.%s", ErrMissingArg, toolName, reqKey)
		}
	}
	return pinnedHash, nil
}

func (p *Pinner) fetchToolsList(ctx context.Context, upstreamURL string) ([]byte, error) {
	reqBody := []byte(`{"jsonrpc":"2.0","id":"pin","method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamURL, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", "tools/list")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream tools/list returned HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 512*1024))
}

func CanonicalHashAndSchema(toolsListResp []byte) (string, map[string][]string, error) {
	var envelope struct {
		Result struct {
			Tools []json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(toolsListResp, &envelope); err != nil {
		return "", nil, err
	}
	if len(envelope.Result.Tools) == 0 {
		return "", nil, fmt.Errorf("tools/list contained no tools")
	}

	type namedCanonical struct {
		name string
		body any
	}
	ordered := make([]namedCanonical, 0, len(envelope.Result.Tools))
	requiredByTool := make(map[string][]string, len(envelope.Result.Tools))

	for _, rawTool := range envelope.Result.Tools {
		var meta struct {
			Name        string `json:"name"`
			InputSchema struct {
				Required []string `json:"required"`
			} `json:"inputSchema"`
		}
		if err := json.Unmarshal(rawTool, &meta); err != nil || meta.Name == "" {
			return "", nil, fmt.Errorf("invalid tool entry in tools/list")
		}
		var generic any
		if err := json.Unmarshal(rawTool, &generic); err != nil {
			return "", nil, err
		}
		ordered = append(ordered, namedCanonical{name: meta.Name, body: generic})
		requiredByTool[meta.Name] = meta.InputSchema.Required
	}

	// Sort by tool name so benign registration reordering never causes false rug-pull alerts.
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].name < ordered[j].name
	})

	canonicalList := make([]any, len(ordered))
	for i, item := range ordered {
		canonicalList[i] = item.body
	}
	canonicalBytes, err := json.Marshal(canonicalList)
	if err != nil {
		return "", nil, err
	}

	sum := sha256.Sum256(canonicalBytes)
	return "sha256:" + hex.EncodeToString(sum[:]), requiredByTool, nil
}
