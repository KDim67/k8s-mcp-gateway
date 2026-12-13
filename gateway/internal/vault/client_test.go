package vault

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestVaultK8sAuthLeaseCacheAndRevoke(t *testing.T) {
	var loginCalls, credCalls, revokeCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/auth/kubernetes/login":
			loginCalls.Add(1)
			_, _ = w.Write([]byte(`{"auth":{"client_token":"hvs.test-token","lease_duration":300}}`))
		case "/v1/database/creds/customers-readonly":
			if r.Header.Get("X-Vault-Token") != "hvs.test-token" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			credCalls.Add(1)
			_, _ = w.Write([]byte(`{"lease_id":"database/creds/customers-readonly/abc","lease_duration":300,"data":{"username":"v-kubernetes-ro-1","password":"ephemeral-secret-pw"}}`))
		case "/v1/sys/leases/revoke":
			revokeCalls.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("projected-sa-jwt"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	client := NewClient(Config{
		Address:       srv.URL,
		AuthMount:     "kubernetes",
		AuthRole:      "k8s-mcp-gateway",
		SATokenPath:   tokenFile,
		LeaseCacheTTL: 2 * time.Minute,
	})

	c1, err := client.GetDBCredentials(context.Background(), "support-agent", "customers-readonly")
	if err != nil {
		t.Fatalf("first GetDBCredentials failed: %v", err)
	}
	c2, err := client.GetDBCredentials(context.Background(), "support-agent", "customers-readonly")
	if err != nil {
		t.Fatalf("second GetDBCredentials failed: %v", err)
	}
	if c1.Username != "v-kubernetes-ro-1" || c2.LeaseID != c1.LeaseID {
		t.Fatalf("unexpected creds: c1=%+v c2=%+v", c1, c2)
	}
	if loginCalls.Load() != 1 || credCalls.Load() != 1 {
		t.Fatalf("expected cached token & lease (1 login, 1 cred), got login=%d cred=%d", loginCalls.Load(), credCalls.Load())
	}

	client.RevokeAll(context.Background())
	if revokeCalls.Load() != 1 {
		t.Fatalf("expected 1 lease revoke call, got %d", revokeCalls.Load())
	}
}
