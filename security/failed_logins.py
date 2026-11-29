import uuid
from collections import defaultdict, deque
from threading import Lock
from time import monotonic

from security.rate_limiter import (
    RateLimitUnavailable,
    _redis_key,
    _validate_policy,
    _window_milliseconds,
)


class FailedLoginMonitor:
    def __init__(self, limit, window_seconds):
        _validate_policy(limit, window_seconds)
        self.limit = limit
        self.window_seconds = window_seconds
        self._failures = defaultdict(deque)
        self._lock = Lock()

    def record_failure(self, client_key):
        now = monotonic()
        with self._lock:
            failures = self._recent_failures(client_key, now)
            failures.append(now)
            return len(failures)

    def is_locked(self, client_key):
        with self._lock:
            failures = self._recent_failures(client_key, monotonic())
            if not failures:
                self._failures.pop(client_key, None)
            return len(failures) >= self.limit

    def clear(self, client_key):
        with self._lock:
            self._failures.pop(client_key, None)

    def _recent_failures(self, client_key, now):
        failures = self._failures[client_key]
        while failures and now - failures[0] >= self.window_seconds:
            failures.popleft()
        return failures


class RedisFailedLoginMonitor:
    _RECORD_FAILURE_SCRIPT = """
local time = redis.call('TIME')
local now = (tonumber(time[1]) * 1000) + math.floor(tonumber(time[2]) / 1000)
local key = KEYS[1]
local window = tonumber(ARGV[1])
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
redis.call('ZADD', key, now, ARGV[2])
redis.call('PEXPIRE', key, window + 1000)
return redis.call('ZCARD', key)
"""
    _COUNT_FAILURES_SCRIPT = """
local time = redis.call('TIME')
local now = (tonumber(time[1]) * 1000) + math.floor(tonumber(time[2]) / 1000)
local key = KEYS[1]
local window = tonumber(ARGV[1])
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
return redis.call('ZCARD', key)
"""

    def __init__(self, client, limit, window_seconds, key_prefix):
        _validate_policy(limit, window_seconds)
        from redis.exceptions import RedisError

        self._client = client
        self._redis_error = RedisError
        self.limit = limit
        self.window_seconds = window_seconds
        self.key_prefix = key_prefix

    def record_failure(self, client_key):
        return int(
            self._execute(
                self._RECORD_FAILURE_SCRIPT,
                client_key,
                _window_milliseconds(self.window_seconds),
                uuid.uuid4().hex,
            )
        )

    def is_locked(self, client_key):
        count = self._execute(
            self._COUNT_FAILURES_SCRIPT,
            client_key,
            _window_milliseconds(self.window_seconds),
        )
        return int(count) >= self.limit

    def clear(self, client_key):
        try:
            self._client.delete(_redis_key(self.key_prefix, "failed-logins", client_key))
        except self._redis_error:
            raise RateLimitUnavailable(
                "The shared rate-limit service is unavailable."
            ) from None

    def _execute(self, script, client_key, *args):
        try:
            return self._client.eval(
                script,
                1,
                _redis_key(self.key_prefix, "failed-logins", client_key),
                *args,
            )
        except self._redis_error:
            raise RateLimitUnavailable(
                "The shared rate-limit service is unavailable."
            ) from None
