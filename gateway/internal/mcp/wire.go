package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

var (
	ErrInvalidRequest = errors.New("invalid MCP JSON-RPC request")
	ErrHeaderMismatch = errors.New("MCP routing header disagrees with JSON-RPC body")
)

type RPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type ToolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

type ParsedRequest struct {
	RawBody         []byte
	RPC             RPCRequest
	ToolName        string
	Arguments       map[string]any
	ProtocolVersion string
}

func ParseAndValidate(headers http.Header, body []byte) (ParsedRequest, error) {
	var rpc RPCRequest
	if err := json.Unmarshal(body, &rpc); err != nil {
		return ParsedRequest{}, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	if rpc.JSONRPC != "2.0" || rpc.Method == "" {
		return ParsedRequest{}, fmt.Errorf("%w: jsonrpc=2.0 and method are required", ErrInvalidRequest)
	}

	// Reject any mismatch between HTTP routing headers and the JSON-RPC body.
	if hdrMethod := headers.Get("Mcp-Method"); hdrMethod != "" && hdrMethod != rpc.Method {
		return ParsedRequest{}, fmt.Errorf("%w: Mcp-Method=%q body.method=%q", ErrHeaderMismatch, hdrMethod, rpc.Method)
	}

	parsed := ParsedRequest{
		RawBody:         body,
		RPC:             rpc,
		Arguments:       map[string]any{},
		ProtocolVersion: headers.Get("MCP-Protocol-Version"),
	}

	if rpc.Method == "tools/call" {
		var params ToolCallParams
		if err := json.Unmarshal(rpc.Params, &params); err != nil || params.Name == "" {
			return ParsedRequest{}, fmt.Errorf("%w: tools/call requires params.name", ErrInvalidRequest)
		}
		if hdrName := headers.Get("Mcp-Name"); hdrName != "" && hdrName != params.Name {
			return ParsedRequest{}, fmt.Errorf("%w: Mcp-Name=%q params.name=%q", ErrHeaderMismatch, hdrName, params.Name)
		}
		parsed.ToolName = params.Name
		if params.Arguments != nil {
			parsed.Arguments = params.Arguments
		}
	} else if hdrName := headers.Get("Mcp-Name"); hdrName != "" {
		return ParsedRequest{}, fmt.Errorf("%w: Mcp-Name set for non-tool method %q", ErrHeaderMismatch, rpc.Method)
	}

	return parsed, nil
}
