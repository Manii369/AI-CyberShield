import shutil
import socket
import subprocess
import time
import unittest
from unittest.mock import patch

from security.rate_limiter import (
    RateLimitUnavailable,
    RateLimiter,
    RedisRateLimiter,
    create_rate_limit_backends,
)

try:
    import redis
except ImportError:
    redis = None


def redis_test_available():
    return redis is not None and shutil.which("redis-server") is not None


@unittest.skipUnless(
    redis_test_available(),
    "Redis tests require redis-py and the redis-server executable.",
)
class RedisRateLimiterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            cls.port = reservation.getsockname()[1]
        cls.process = subprocess.Popen(
            [
                shutil.which("redis-server"),
                "--bind",
                "127.0.0.1",
                "--port",
                str(cls.port),
                "--save",
                "",
                "--appendonly",
                "no",
                "--protected-mode",
                "no",
                "--loglevel",
                "warning",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cls.client = redis.Redis(
            host="127.0.0.1",
            port=cls.port,
            socket_timeout=0.25,
            socket_connect_timeout=0.25,
        )
        for _ in range(50):
            if cls.process.poll() is not None:
                raise RuntimeError("Redis test server exited during startup.")
            try:
                cls.client.ping()
                break
            except redis.exceptions.RedisError:
                time.sleep(0.02)
        else:
            cls.process.terminate()
            cls.process.wait(timeout=2)
            raise RuntimeError("Redis test server did not start.")

    @classmethod
    def tearDownClass(cls):
        cls.client.close()
        cls.process.terminate()
        cls.process.wait(timeout=2)

    def setUp(self):
        self.client.flushdb()

    def test_independent_limiter_instances_share_the_same_window(self):
        first_worker = RedisRateLimiter(self.client, 2, 60, "test:shared")
        second_worker = RedisRateLimiter(self.client, 2, 60, "test:shared")

        self.assertTrue(first_worker.allow("customer-key"))
        self.assertTrue(second_worker.allow("customer-key"))
        self.assertFalse(first_worker.allow("customer-key"))

    def test_redis_backend_shares_failed_login_state_and_clears_it(self):
        config = {
            "RATE_LIMIT_BACKEND": "redis",
            "REDIS_URL": f"redis://127.0.0.1:{self.port}/0",
            "REDIS_KEY_PREFIX": "test:factory",
            "REDIS_SOCKET_TIMEOUT": 0.25,
            "RATE_LIMIT": 10,
            "RATE_LIMIT_WINDOW": 60,
            "INGEST_RATE_LIMIT": 5,
            "INGEST_RATE_WINDOW": 60,
            "FAILED_LOGIN_LIMIT": 2,
            "FAILED_LOGIN_WINDOW": 60,
            "PASSWORD_RESET_RATE_LIMIT": 3,
            "PASSWORD_RESET_RATE_WINDOW": 120,
        }
        request_limiter, ingest_limiter, first_monitor, reset_limiter = (
            create_rate_limit_backends(config)
        )
        second_monitor = create_rate_limit_backends(config)[2]
        second_reset_limiter = create_rate_limit_backends(config)[3]

        self.assertTrue(request_limiter.allow("client"))
        self.assertTrue(ingest_limiter.allow("credential:8"))
        self.assertTrue(reset_limiter.allow("ip:client"))
        self.assertTrue(second_reset_limiter.allow("ip:client"))
        self.assertTrue(reset_limiter.allow("ip:client"))
        self.assertFalse(second_reset_limiter.allow("ip:client"))
        self.assertEqual(first_monitor.record_failure("client"), 1)
        self.assertFalse(second_monitor.is_locked("client"))
        self.assertEqual(first_monitor.record_failure("client"), 2)
        self.assertTrue(second_monitor.is_locked("client"))
        second_monitor.clear("client")
        self.assertFalse(first_monitor.is_locked("client"))

    def test_missing_or_unavailable_redis_fails_closed(self):
        with self.assertRaisesRegex(RuntimeError, "REDIS_URL is required"):
            create_rate_limit_backends({"RATE_LIMIT_BACKEND": "redis", "REDIS_URL": None})

        class FailingRedisClient:
            def ping(self):
                raise redis.exceptions.ConnectionError("private connection detail")

            def eval(self, *_args):
                raise redis.exceptions.ConnectionError("private connection detail")

        limiter = RedisRateLimiter(FailingRedisClient(), 1, 60, "test:failure")
        with self.assertRaises(RateLimitUnavailable):
            limiter.allow("client")

        with patch(
            "redis.Redis.from_url",
            return_value=FailingRedisClient(),
        ):
            with self.assertRaisesRegex(RuntimeError, "service is unavailable"):
                config = {
                    "RATE_LIMIT_BACKEND": "redis",
                    "REDIS_URL": "redis://example.invalid",
                    "REDIS_KEY_PREFIX": "test:unavailable",
                    "REDIS_SOCKET_TIMEOUT": 0.1,
                    "RATE_LIMIT": 10,
                    "RATE_LIMIT_WINDOW": 60,
                    "INGEST_RATE_LIMIT": 5,
                    "INGEST_RATE_WINDOW": 60,
                    "FAILED_LOGIN_LIMIT": 2,
                    "FAILED_LOGIN_WINDOW": 60,
                }
                create_rate_limit_backends(config)


class InMemoryRateLimiterTests(unittest.TestCase):
    def test_existing_limit_and_window_behavior_is_preserved(self):
        limiter = RateLimiter(1, 60)
        self.assertTrue(limiter.allow("same-client"))
        self.assertFalse(limiter.allow("same-client"))
        self.assertTrue(limiter.allow("different-client"))


if __name__ == "__main__":
    unittest.main()
