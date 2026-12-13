package opa

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type Input struct {
	AgentSub     string         `json:"agent_sub"`
	AgentRole    string         `json:"agent_role"`
	TargetServer string         `json:"target_server"`
	MCPMethod    string         `json:"mcp_method"`
	ToolName     string         `json:"tool_name,omitempty"`
	Arguments    map[string]any `json:"arguments"`
}

type Decision struct {
	Allow      bool   `json:"allow"`
	Reason     string `json:"reason"`
	DecisionID string `json:"-"`
}

type Client struct {
	endpoint   string
	httpClient *http.Client
}

func NewClient(endpoint string, timeout time.Duration) *Client {
	// Always enable strict built-in errors so policy evaluation errors fail closed.
	sep := "?"
	if strings.Contains(endpoint, "?") {
		sep = "&"
	}
	return &Client{
		endpoint:   endpoint + sep + "strict-builtin-errors=true",
		httpClient: &http.Client{Timeout: timeout},
	}
}

type queryRequest struct {
	Input Input `json:"input"`
}

type queryResponse struct {
	DecisionID string    `json:"decision_id"`
	Result     *Decision `json:"result"`
}

func (c *Client) Evaluate(ctx context.Context, input Input) (Decision, error) {
	payload, err := json.Marshal(queryRequest{Input: input})
	if err != nil {
		return Decision{}, fmt.Errorf("marshal opa input: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return Decision{}, fmt.Errorf("build opa request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return Decision{}, fmt.Errorf("opa request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Decision{}, fmt.Errorf("opa returned HTTP %d", resp.StatusCode)
	}

	var parsed queryResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return Decision{}, fmt.Errorf("decode opa response: %w", err)
	}
	// OPA returns 200 OK with {} when a rule path is undefined; treat missing result as deny.
	if parsed.Result == nil {
		return Decision{
			Allow:      false,
			Reason:     "undefined policy result",
			DecisionID: parsed.DecisionID,
		}, nil
	}

	out := *parsed.Result
	out.DecisionID = parsed.DecisionID
	return out, nil
}
