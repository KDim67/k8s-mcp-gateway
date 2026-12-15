package inspector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/proxy"
)

type Client struct {
	endpoint   string
	httpClient *http.Client
}

func NewClient(endpoint string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 250 * time.Millisecond
	}
	return &Client{
		endpoint:   endpoint,
		httpClient: &http.Client{Timeout: timeout},
	}
}

type classifyRequest struct {
	Text    string  `json:"text"`
	Signals Signals `json:"signals"`
}

type classifyResponse struct {
	Allow  bool    `json:"allow"`
	Score  float64 `json:"score"`
	Action string  `json:"action"`
	Reason string  `json:"reason"`
}

func (c *Client) Inspect(ctx context.Context, payload []byte) (proxy.OutputInspection, error) {
	extracted := ExtractInspectableText(payload)
	norm := Normalize(extracted)

	body, err := json.Marshal(classifyRequest{
		Text:    norm.Text,
		Signals: norm.Signals,
	})
	if err != nil {
		return proxy.OutputInspection{}, fmt.Errorf("marshal classify request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return proxy.OutputInspection{}, fmt.Errorf("build classify request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return proxy.OutputInspection{}, fmt.Errorf("classifier request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return proxy.OutputInspection{}, fmt.Errorf("classifier returned HTTP %d", resp.StatusCode)
	}

	var parsed classifyResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return proxy.OutputInspection{}, fmt.Errorf("decode classifier response: %w", err)
	}

	return proxy.OutputInspection{
		Allow:  parsed.Allow,
		Score:  parsed.Score,
		Action: parsed.Action,
		Reason: parsed.Reason,
	}, nil
}
