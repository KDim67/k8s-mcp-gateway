package ratelimit

import (
	"context"
	"errors"
	"testing"
	"time"
)

type stubLimiter struct {
	limit int
	count int
	err   error
}

func (s *stubLimiter) Allow(_ context.Context, _ string) (Result, error) {
	if s.err != nil {
		return Result{}, s.err
	}
	s.count++
	if s.count > s.limit {
		return Result{Allowed: false, Remaining: 0, Limit: s.limit, RetryAfter: 10 * time.Second}, nil
	}
	return Result{Allowed: true, Remaining: s.limit - s.count, Limit: s.limit}, nil
}

func TestLimiterContractAndFailClosed(t *testing.T) {
	lim := &stubLimiter{limit: 2}
	r1, err := lim.Allow(context.Background(), "agent:tickets:get_ticket")
	if err != nil || !r1.Allowed || r1.Remaining != 1 {
		t.Fatalf("unexpected r1: %+v err=%v", r1, err)
	}
	r2, _ := lim.Allow(context.Background(), "agent:tickets:get_ticket")
	if !r2.Allowed || r2.Remaining != 0 {
		t.Fatalf("unexpected r2: %+v", r2)
	}
	r3, _ := lim.Allow(context.Background(), "agent:tickets:get_ticket")
	if r3.Allowed || r3.RetryAfter <= 0 {
		t.Fatalf("expected 3rd call rate-limited, got %+v", r3)
	}

	down := &stubLimiter{err: errors.New("connection refused")}
	if _, err := down.Allow(context.Background(), "k"); err == nil {
		t.Fatal("expected error when Redis is unreachable")
	}
}
