import hashlib
import math
import uuid
from collections import defaultdict, deque
from threading import Lock
from time import monotonic
from typing import Protocol


class RateLimitUnavailable(RuntimeError):
    """Raised when a configured shared rate-limit backend cannot be reached."""


class RequestRateLimitStore(Protocol):
    def allow(self, client_key: str) -> bool: ...


def _validate_policy(limit, window_seconds):
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("Rate-limit count must be a positive integer.")
    if (
        isinstance(window_seconds, bool)
        or not isinstance(window_seconds, (int, float))
        or not math.isfinite(window_seconds)
        or window_seconds <= 0
    ):
        raise ValueError("Rate-limit window must be positive.")


def _redis_key(prefix, policy, client_key):
    digest = hashlib.sha256(str(client_key).encode("utf-8")).hexdigest()
    return f"{prefix}:{policy}:{digest}"


def _window_milliseconds(window_seconds):
    return max(1, round(window_seconds * 1000))


class RateLimiter:
    def __init__(self, limit, window_seconds):
        _validate_policy(limit, window_seconds)
        self.limit = limit
        self.window_seconds = window_seconds
        self._requests = defaultdict(deque)
        self._lock = Lock()

    def allow(self, client_key):
        now = monotonic()
        with self._lock:
            requests = self._requests[client_key]
            while requests and now - requests[0] >= self.window_seconds:
                requests.popleft()
            if not requests:
                self._requests.pop(client_key, None)
                requests = self._requests[client_key]
            if len(requests) >= self.limit:
                return False
            requests.append(now)
            return True


class RedisRateLimiter:
    _ALLOW_SCRIPT = """
local time = redis.call('TIME')
local now = (tonumber(time[1]) * 1000) + math.floor(tonumber(time[2]) / 1000)
local window = tonumber(ARGV[1])
local key = KEYS[1]
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
if redis.call('ZCARD', key) >= tonumber(ARGV[2]) then
    return 0
end
redis.call('ZADD', key, now, ARGV[3])
redis.call('PEXPIRE', key, window + 1000)
return 1
"""

    def __init__(self, client, limit, window_seconds, key_prefix):
        _validate_policy(limit, window_seconds)
        from redis.exceptions import RedisError

        self._client = client
        self._redis_error = RedisError
        self.limit = limit
        self.window_seconds = window_seconds
        self.key_prefix = key_prefix

    def allow(self, client_key):
        key = _redis_key(self.key_prefix, "requests", client_key)
        try:
            allowed = self._client.eval(
                self._ALLOW_SCRIPT,
                1,
                key,
                _window_milliseconds(self.window_seconds),
                self.limit,
                uuid.uuid4().hex,
            )
        except self._redis_error:
            raise RateLimitUnavailable(
                "The shared rate-limit service is unavailable."
            ) from None
        return bool(allowed)


def create_rate_limit_backends(config):
    backend = config["RATE_LIMIT_BACKEND"]
    if backend == "memory":
        from security.failed_logins import FailedLoginMonitor

        return (
            RateLimiter(config["RATE_LIMIT"], config["RATE_LIMIT_WINDOW"]),
            RateLimiter(
                config["INGEST_RATE_LIMIT"], config["INGEST_RATE_WINDOW"]
            ),
            FailedLoginMonitor(
                config["FAILED_LOGIN_LIMIT"], config["FAILED_LOGIN_WINDOW"]
            ),
            RateLimiter(
                config.get("PASSWORD_RESET_RATE_LIMIT", 5),
                config.get("PASSWORD_RESET_RATE_WINDOW", 300),
            ),
        )
    if backend != "redis":
        raise ValueError("CYBERSHIELD_RATE_LIMIT_BACKEND must be memory or redis.")
    if not config.get("REDIS_URL"):
        raise RuntimeError("CYBERSHIELD_REDIS_URL is required for Redis rate limiting.")
    if (
        not math.isfinite(config["REDIS_SOCKET_TIMEOUT"])
        or config["REDIS_SOCKET_TIMEOUT"] <= 0
    ):
        raise ValueError("CYBERSHIELD_REDIS_SOCKET_TIMEOUT must be positive.")

    try:
        import redis
    except ImportError:
        raise RuntimeError(
            "Install the optional Redis dependency to enable shared rate limiting."
        ) from None

    try:
        client = redis.Redis.from_url(
            config["REDIS_URL"],
            socket_timeout=config["REDIS_SOCKET_TIMEOUT"],
            socket_connect_timeout=config["REDIS_SOCKET_TIMEOUT"],
            decode_responses=True,
        )
        client.ping()
    except (redis.exceptions.RedisError, TypeError, ValueError):
        raise RuntimeError(
            "The configured Redis rate-limit service is unavailable."
        ) from None

    from security.failed_logins import RedisFailedLoginMonitor

    key_prefix = config["REDIS_KEY_PREFIX"]
    return (
        RedisRateLimiter(
            client,
            config["RATE_LIMIT"],
            config["RATE_LIMIT_WINDOW"],
            f"{key_prefix}:requests",
        ),
        RedisRateLimiter(
            client,
            config["INGEST_RATE_LIMIT"],
            config["INGEST_RATE_WINDOW"],
            f"{key_prefix}:ingest",
        ),
        RedisFailedLoginMonitor(
            client,
            config["FAILED_LOGIN_LIMIT"],
            config["FAILED_LOGIN_WINDOW"],
            key_prefix,
        ),
        RedisRateLimiter(
            client,
            config.get("PASSWORD_RESET_RATE_LIMIT", 5),
            config.get("PASSWORD_RESET_RATE_WINDOW", 300),
            f"{key_prefix}:password-reset",
        ),
    )
