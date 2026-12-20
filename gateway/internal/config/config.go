package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"time"
)

type Upstream struct {
	URL            string `json:"url"`
	RequiresVault  bool   `json:"requires_vault"`
	VaultDBRole    string `json:"vault_db_role,omitempty"`
	InspectOutput  bool   `json:"inspect_output"`
}

type Config struct {
	ListenAddr          string
	JWTSecret           string
	JWTAudience         string
	OPAURL              string
	OPATimeout          time.Duration
	VaultAddr           string
	VaultAuthMount      string
	VaultAuthRole       string
	VaultToken          string
	VaultSATokenPath    string
	VaultLeaseTTL       time.Duration
	GatewaySharedToken  string
	SchemaCheckInterval time.Duration
	MaxResponseBytes    int64
	ClassifierURL       string
	ClassifierTimeout   time.Duration
	RedisAddr           string
	RedisPassword       string
	RateLimitMax        int
	RateLimitWindow     time.Duration
	EnableDemoAPI       bool
	Upstreams           map[string]Upstream
}

func Load() (Config, error) {
	cfg := Config{
		ListenAddr:          envOr("LISTEN_ADDR", ":8080"),
		JWTSecret:           os.Getenv("JWT_SECRET"),
		JWTAudience:         envOr("JWT_AUDIENCE", "k8s-mcp-gateway"),
		OPAURL:              envOr("OPA_URL", "http://127.0.0.1:8181/v1/data/gateway/authz/decision"),
		OPATimeout:          envDuration("OPA_TIMEOUT", 200*time.Millisecond),
		VaultAddr:           envOr("VAULT_ADDR", "http://vault.vault.svc.cluster.local:8200"),
		VaultAuthMount:      envOr("VAULT_AUTH_MOUNT", "kubernetes"),
		VaultAuthRole:       envOr("VAULT_AUTH_ROLE", "k8s-mcp-gateway"),
		VaultToken:          os.Getenv("VAULT_TOKEN"),
		VaultSATokenPath:    envOr("VAULT_SA_TOKEN_PATH", "/var/run/secrets/vault/token"),
		VaultLeaseTTL:       envDuration("VAULT_LEASE_CACHE_TTL", 2*time.Minute),
		GatewaySharedToken:  os.Getenv("GATEWAY_SHARED_TOKEN"),
		SchemaCheckInterval: envDuration("SCHEMA_CHECK_INTERVAL", 5*time.Second),
		MaxResponseBytes:    envInt64("MAX_RESPONSE_BYTES", 256*1024),
		ClassifierURL:       os.Getenv("CLASSIFIER_URL"),
		ClassifierTimeout:   envDuration("CLASSIFIER_TIMEOUT", 500*time.Millisecond),
		RedisAddr:           os.Getenv("REDIS_ADDR"),
		RedisPassword:       os.Getenv("REDIS_PASSWORD"),
		RateLimitMax:        int(envInt64("RATE_LIMIT_MAX", 150)),
		RateLimitWindow:     envDuration("RATE_LIMIT_WINDOW", time.Minute),
		EnableDemoAPI:       os.Getenv("ENABLE_DEMO_API") == "true",
	}

	if cfg.JWTSecret == "" {
		return Config{}, fmt.Errorf("JWT_SECRET is required")
	}

	rawUpstreams := os.Getenv("UPSTREAMS_JSON")
	if rawUpstreams == "" {
		cfg.Upstreams = defaultUpstreams()
	} else {
		if err := json.Unmarshal([]byte(rawUpstreams), &cfg.Upstreams); err != nil {
			return Config{}, fmt.Errorf("parse UPSTREAMS_JSON: %w", err)
		}
	}
	if len(cfg.Upstreams) == 0 {
		return Config{}, fmt.Errorf("at least one upstream MCP server must be configured")
	}

	return cfg, nil
}

func defaultUpstreams() map[string]Upstream {
	return map[string]Upstream{
		"tickets": {
			URL:           "http://tickets-mcp.mcp-testbed.svc.cluster.local:8001/mcp",
			InspectOutput: true,
		},
		"customers-db": {
			URL:           "http://customers-db-mcp.mcp-testbed.svc.cluster.local:8002/mcp",
			RequiresVault: true,
			VaultDBRole:   "customers-readonly",
		},
		"notifier": {
			URL: "http://notifier-mcp.mcp-testbed.svc.cluster.local:8003/mcp",
		},
		"utils": {
			URL: "http://utils-mcp.mcp-testbed.svc.cluster.local:8004/mcp",
		},
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return fallback
	}
	return d
}

func envInt64(key string, fallback int64) int64 {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}
