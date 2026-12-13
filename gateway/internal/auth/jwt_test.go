package auth

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testSecret = "super-secret-signing-key-for-tests"

func signToken(t *testing.T, claims AgentClaims, secret string) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

func TestVerifyHeaderValid(t *testing.T) {
	v, err := NewVerifier(testSecret, "k8s-mcp-gateway")
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}

	token := signToken(t, AgentClaims{
		AgentRole: "support-agent",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "system:serviceaccount:mcp-agents:support-agent",
			Audience:  jwt.ClaimStrings{"k8s-mcp-gateway"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
		},
	}, testSecret)

	id, err := v.VerifyHeader("Bearer " + token)
	if err != nil {
		t.Fatalf("expected valid token, got error: %v", err)
	}
	if id.AgentRole != "support-agent" || id.Subject != "system:serviceaccount:mcp-agents:support-agent" {
		t.Fatalf("unexpected identity: %+v", id)
	}
}

func TestVerifyHeaderRejectsBadAudienceAndMissingExp(t *testing.T) {
	v, _ := NewVerifier(testSecret, "k8s-mcp-gateway")

	wrongAud := signToken(t, AgentClaims{
		AgentRole: "support-agent",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "agent-1",
			Audience:  jwt.ClaimStrings{"other-service"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
		},
	}, testSecret)
	if _, err := v.VerifyHeader("Bearer " + wrongAud); err == nil {
		t.Fatal("expected error for wrong audience")
	}

	noExp := signToken(t, AgentClaims{
		AgentRole: "support-agent",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:  "agent-1",
			Audience: jwt.ClaimStrings{"k8s-mcp-gateway"},
		},
	}, testSecret)
	if _, err := v.VerifyHeader("Bearer " + noExp); err == nil {
		t.Fatal("expected error when exp claim is missing")
	}

	if _, err := v.VerifyHeader(""); err == nil {
		t.Fatal("expected error for missing Authorization header")
	}
}
