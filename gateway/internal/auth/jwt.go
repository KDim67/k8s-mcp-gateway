package auth

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	ErrMissingToken = errors.New("missing bearer token")
	ErrInvalidToken = errors.New("invalid bearer token")
)

type AgentClaims struct {
	AgentRole string `json:"agent_role"`
	jwt.RegisteredClaims
}

type Identity struct {
	Subject   string
	AgentRole string
}

type Verifier struct {
	secret   []byte
	audience string
}

func NewVerifier(secret, audience string) (*Verifier, error) {
	if len(secret) < 16 {
		return nil, fmt.Errorf("jwt secret must be at least 16 bytes")
	}
	if audience == "" {
		return nil, fmt.Errorf("jwt audience is required")
	}
	return &Verifier{
		secret:   []byte(secret),
		audience: audience,
	}, nil
}

func (v *Verifier) VerifyHeader(authHeader string) (Identity, error) {
	prefix, tokenStr, ok := strings.Cut(authHeader, " ")
	if !ok || !strings.EqualFold(prefix, "Bearer") || strings.TrimSpace(tokenStr) == "" {
		return Identity{}, ErrMissingToken
	}

	claims := &AgentClaims{}
	// Pin algorithm, audience, and expiration to prevent alg-confusion and token replay.
	_, err := jwt.ParseWithClaims(
		strings.TrimSpace(tokenStr),
		claims,
		func(_ *jwt.Token) (any, error) {
			return v.secret, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithAudience(v.audience),
		jwt.WithExpirationRequired(),
		jwt.WithStrictDecoding(),
	)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	if claims.Subject == "" || claims.AgentRole == "" {
		return Identity{}, fmt.Errorf("%w: sub and agent_role claims are required", ErrInvalidToken)
	}

	return Identity{
		Subject:   claims.Subject,
		AgentRole: claims.AgentRole,
	}, nil
}

func (v *Verifier) MintToken(subject, role string, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, AgentClaims{
		AgentRole: role,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   subject,
			Audience:  jwt.ClaimStrings{v.audience},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(ttl)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	})
	return tok.SignedString(v.secret)
}
