package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type DBCredentials struct {
	Username string
	Password string
	LeaseID  string
	Expires  time.Time
}

type Config struct {
	Address       string
	AuthMount     string
	AuthRole      string
	StaticToken   string
	SATokenPath   string
	LeaseCacheTTL time.Duration
	Timeout       time.Duration
}

type Client struct {
	cfg        Config
	httpClient *http.Client

	mu          sync.RWMutex
	token       string
	tokenExpiry time.Time
	leases      map[string]DBCredentials
}

func NewClient(cfg Config) *Client {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if cfg.LeaseCacheTTL <= 0 {
		cfg.LeaseCacheTTL = 2 * time.Minute
	}
	if cfg.AuthMount == "" {
		cfg.AuthMount = "kubernetes"
	}
	return &Client{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: timeout},
		token:      cfg.StaticToken,
		leases:     make(map[string]DBCredentials),
	}
}

func (c *Client) GetDBCredentials(ctx context.Context, agentRole, dbRole string) (DBCredentials, error) {
	cacheKey := agentRole + ":" + dbRole

	c.mu.RLock()
	if cached, ok := c.leases[cacheKey]; ok && time.Now().Add(15*time.Second).Before(cached.Expires) {
		c.mu.RUnlock()
		return cached, nil
	}
	c.mu.RUnlock()

	token, err := c.ensureToken(ctx)
	if err != nil {
		return DBCredentials{}, err
	}

	url := strings.TrimRight(c.cfg.Address, "/") + "/v1/database/creds/" + dbRole
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return DBCredentials{}, err
	}
	req.Header.Set("X-Vault-Token", token)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return DBCredentials{}, fmt.Errorf("vault db creds request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return DBCredentials{}, fmt.Errorf("vault db creds returned HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		LeaseID       string `json:"lease_id"`
		LeaseDuration int    `json:"lease_duration"`
		Data          struct {
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return DBCredentials{}, fmt.Errorf("decode vault db creds: %w", err)
	}
	if parsed.Data.Username == "" || parsed.Data.Password == "" {
		return DBCredentials{}, fmt.Errorf("vault returned empty database credentials")
	}

	ttl := c.cfg.LeaseCacheTTL
	if parsed.LeaseDuration > 0 {
		halfLease := time.Duration(parsed.LeaseDuration/2) * time.Second
		if halfLease > 0 && halfLease < ttl {
			ttl = halfLease
		}
	}

	creds := DBCredentials{
		Username: parsed.Data.Username,
		Password: parsed.Data.Password,
		LeaseID:  parsed.LeaseID,
		Expires:  time.Now().Add(ttl),
	}

	c.mu.Lock()
	c.leases[cacheKey] = creds
	c.mu.Unlock()
	return creds, nil
}

func (c *Client) ActivePasswords() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]string, 0, len(c.leases))
	for _, creds := range c.leases {
		if creds.Password != "" {
			out = append(out, creds.Password)
		}
	}
	return out
}

func (c *Client) RevokeAll(ctx context.Context) {
	c.mu.Lock()
	token := c.token
	leases := make([]DBCredentials, 0, len(c.leases))
	for k, v := range c.leases {
		leases = append(leases, v)
		delete(c.leases, k)
	}
	c.mu.Unlock()

	if token == "" {
		return
	}
	url := strings.TrimRight(c.cfg.Address, "/") + "/v1/sys/leases/revoke"
	for _, lease := range leases {
		if lease.LeaseID == "" {
			continue
		}
		payload, _ := json.Marshal(map[string]string{"lease_id": lease.LeaseID})
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(payload))
		if err != nil {
			continue
		}
		req.Header.Set("X-Vault-Token", token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.httpClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}
}

func (c *Client) ensureToken(ctx context.Context) (string, error) {
	c.mu.RLock()
	if c.cfg.StaticToken != "" {
		c.mu.RUnlock()
		return c.cfg.StaticToken, nil
	}
	if c.token != "" && time.Now().Add(30*time.Second).Before(c.tokenExpiry) {
		tok := c.token
		c.mu.RUnlock()
		return tok, nil
	}
	c.mu.RUnlock()

	jwtBytes, err := os.ReadFile(c.cfg.SATokenPath)
	if err != nil {
		return "", fmt.Errorf("read projected serviceaccount token %s: %w", c.cfg.SATokenPath, err)
	}

	loginURL := fmt.Sprintf("%s/v1/auth/%s/login", strings.TrimRight(c.cfg.Address, "/"), c.cfg.AuthMount)
	body, _ := json.Marshal(map[string]string{
		"role": c.cfg.AuthRole,
		"jwt":  strings.TrimSpace(string(jwtBytes)),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, loginURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("vault kubernetes auth login failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("vault kubernetes auth returned HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", fmt.Errorf("decode vault auth response: %w", err)
	}
	if parsed.Auth.ClientToken == "" {
		return "", fmt.Errorf("vault auth returned empty client_token")
	}

	ttl := time.Duration(parsed.Auth.LeaseDuration) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}

	c.mu.Lock()
	c.token = parsed.Auth.ClientToken
	c.tokenExpiry = time.Now().Add(ttl)
	c.mu.Unlock()
	return parsed.Auth.ClientToken, nil
}
