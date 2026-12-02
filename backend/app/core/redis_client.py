"""Shared async Redis client plus sliding-window rate limiting and LLM token budgets."""
from __future__ import annotations

import secrets
import time
from datetime import UTC, datetime, timedelta

from redis.asyncio import Redis, from_url

from app.core.config import get_settings

_redis: Redis | None = None


def get_redis() -> Redis:
    global _redis
    if _redis is None:
        _redis = from_url(get_settings().redis_url, decode_responses=True, health_check_interval=30)
    return _redis


async def close_redis() -> None:
    global _redis
    if _redis is not None:
        await _redis.aclose()
        _redis = None


_SLIDING_WINDOW_LUA = """
-- KEYS[1]=zset  ARGV: now_ms, window_ms, limit, member
redis.call('ZREMRANGEBYSCORE', KEYS[1], 0, ARGV[1] - ARGV[2])
local n = redis.call('ZCARD', KEYS[1])
if n >= tonumber(ARGV[3]) then
  local oldest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
  return {0, n, oldest[2] or ARGV[1]}
end
redis.call('ZADD', KEYS[1], ARGV[1], ARGV[4])
redis.call('PEXPIRE', KEYS[1], ARGV[2])
return {1, n + 1, 0}
"""


class RateLimitExceeded(Exception):
    def __init__(self, retry_after: int) -> None:
        super().__init__("rate limit exceeded")
        self.retry_after = retry_after


async def sliding_window_hit(redis: Redis, key: str, limit: int, window_seconds: int) -> None:
    now_ms = int(time.time() * 1000)
    window_ms = window_seconds * 1000
    script = redis.register_script(_SLIDING_WINDOW_LUA)
    allowed, _count, oldest = await script(
        keys=[f"rl:{key}"], args=[now_ms, window_ms, limit, f"{now_ms}-{secrets.token_hex(4)}"]
    )
    if int(allowed) == 0:
        retry = max(1, int((int(float(oldest)) + window_ms - now_ms) / 1000) + 1)
        raise RateLimitExceeded(retry)


class TokenBudgetExceeded(Exception):
    pass


def _budget_key(user_id: str) -> str:
    return f"llmbudget:{user_id}:{datetime.now(UTC):%Y%m%d}"


async def user_daily_quota(redis: Redis, user_id: str) -> int:
    override = await redis.get(f"llmquota:{user_id}")
    return int(override) if override else get_settings().llm_daily_token_quota


async def reserve_tokens(redis: Redis, user_id: str, estimate: int) -> int:
    """Atomically reserve an upper-bound estimate; raises if it would exceed today's quota."""
    key = _budget_key(user_id)
    quota = await user_daily_quota(redis, user_id)
    used = await redis.incrby(key, estimate)
    if used == estimate:
        tomorrow = (datetime.now(UTC) + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        await redis.expireat(key, int(tomorrow.timestamp()) + 3600)
    if used > quota:
        await redis.decrby(key, estimate)
        raise TokenBudgetExceeded(f"daily LLM token quota of {quota} reached")
    return estimate


async def reconcile_tokens(redis: Redis, user_id: str, reserved: int, actual: int) -> None:
    delta = actual - reserved
    if delta:
        await redis.incrby(_budget_key(user_id), delta)


async def tokens_used_today(redis: Redis, user_id: str) -> int:
    v = await redis.get(_budget_key(user_id))
    return int(v) if v else 0
