package ratelimit

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

type Result struct {
	Allowed    bool
	Remaining  int
	Limit      int
	RetryAfter time.Duration
}

type Limiter interface {
	Allow(ctx context.Context, key string) (Result, error)
}

type RedisLimiter struct {
	client redis.UniversalClient
	limit  int
	window time.Duration
}

// Atomic sliding-window counter using a Redis sorted set so limits hold across gateway replicas.
var slidingWindowScript = redis.NewScript(`
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call("ZREMRANGEBYSCORE", key, 0, now_ms - window_ms)
local count = redis.call("ZCARD", key)

if count >= limit then
  local oldest = redis.call("ZRANGE", key, 0, 0, "WITHSCORES")
  local retry_ms = window_ms
  if oldest and #oldest >= 2 then
    retry_ms = math.max(1000, window_ms - (now_ms - tonumber(oldest[2])))
  end
  return {0, 0, retry_ms}
end

redis.call("ZADD", key, now_ms, member)
redis.call("PEXPIRE", key, window_ms)
return {1, limit - count - 1, 0}
`)

func NewRedisLimiter(addr, password string, limit int, window time.Duration) *RedisLimiter {
	if limit <= 0 {
		limit = 60
	}
	if window <= 0 {
		window = time.Minute
	}
	rdb := redis.NewClient(&redis.Options{
		Addr:         addr,
		Password:     password,
		DialTimeout:  250 * time.Millisecond,
		ReadTimeout:  250 * time.Millisecond,
		WriteTimeout: 250 * time.Millisecond,
	})
	return &RedisLimiter{
		client: rdb,
		limit:  limit,
		window: window,
	}
}

func NewRedisLimiterWithClient(client redis.UniversalClient, limit int, window time.Duration) *RedisLimiter {
	return &RedisLimiter{
		client: client,
		limit:  limit,
		window: window,
	}
}

func (l *RedisLimiter) Allow(ctx context.Context, key string) (Result, error) {
	now := time.Now()
	nowMS := now.UnixMilli()
	member := fmt.Sprintf("%d", now.UnixNano())

	raw, err := slidingWindowScript.Run(
		ctx,
		l.client,
		[]string{"rl:" + key},
		nowMS,
		l.window.Milliseconds(),
		l.limit,
		member,
	).Int64Slice()
	if err != nil {
		return Result{}, fmt.Errorf("redis rate limit eval failed: %w", err)
	}
	if len(raw) != 3 {
		return Result{}, fmt.Errorf("unexpected redis rate limit response length %d", len(raw))
	}

	return Result{
		Allowed:    raw[0] == 1,
		Remaining:  int(raw[1]),
		Limit:      l.limit,
		RetryAfter: time.Duration(raw[2]) * time.Millisecond,
	}, nil
}

func (l *RedisLimiter) Close() error {
	return l.client.Close()
}
