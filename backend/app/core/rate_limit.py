"""Redis-backed sliding-window rate limiter with safe in-memory fallback."""

from __future__ import annotations

import threading
import time
import uuid
from collections import defaultdict, deque

import redis

from app.core.config import get_settings
from app.core.exceptions import RateLimitError


class RateLimiter:
    """Sliding-window rate limiter using Redis sorted sets with in-memory fallback."""

    def __init__(self, redis_url: str | None = None, *, use_redis: bool = True) -> None:
        self._redis_client: redis.Redis | None = None
        if use_redis and redis_url:
            try:
                self._redis_client = redis.Redis.from_url(
                    redis_url,
                    socket_connect_timeout=1.0,
                    socket_timeout=1.0,
                    decode_responses=True,
                )
            except Exception:
                self._redis_client = None
        self._memory_windows: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window_seconds: int = 60) -> None:
        """Raise RateLimitError if key exceeds `limit` requests within `window_seconds`."""
        if limit <= 0:
            return
        if self._redis_client is not None:
            try:
                self._check_redis(key, limit, window_seconds)
                return
            except RateLimitError:
                raise
            except Exception:
                # Fall back to in-memory limiter if Redis is unreachable in local/test runs
                pass
        self._check_memory(key, limit, window_seconds)

    def _check_redis(self, key: str, limit: int, window_seconds: int) -> None:
        assert self._redis_client is not None
        now = time.time()
        window_start = now - window_seconds
        redis_key = f"ratelimit:{key}"
        member = f"{now}:{uuid.uuid4()}"

        pipe = self._redis_client.pipeline()
        pipe.zremrangebyscore(redis_key, 0, window_start)
        pipe.zcard(redis_key)
        pipe.zadd(redis_key, {member: now})
        pipe.expire(redis_key, window_seconds + 5)
        _, current_count, _, _ = pipe.execute()

        if int(current_count) >= limit:
            self._redis_client.zrem(redis_key, member)
            raise RateLimitError()

    def _check_memory(self, key: str, limit: int, window_seconds: int) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            dq = self._memory_windows[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                raise RateLimitError()
            dq.append(now)

    def reset(self) -> None:
        """Clear in-memory rate-limit counters (useful in tests)."""
        with self._lock:
            self._memory_windows.clear()


_rate_limiter: RateLimiter | None = None


def get_rate_limiter() -> RateLimiter:
    """Return singleton RateLimiter configured from settings."""
    global _rate_limiter
    if _rate_limiter is None:
        settings = get_settings()
        use_redis = settings.APP_ENV != "test"
        _rate_limiter = RateLimiter(settings.REDIS_URL, use_redis=use_redis)
    return _rate_limiter
