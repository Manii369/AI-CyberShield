import importlib.util
import io
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from flask import request

SDK_PATH = Path(__file__).resolve().parents[1] / "sdk"
if str(SDK_PATH) not in sys.path:
    sys.path.insert(0, str(SDK_PATH))

from app import create_app
from config import validate_production_config
from database import get_db, init_db
from demo_app.app import create_app as create_demo_app
from security.rate_limiter import RedisRateLimiter
from security.logging_config import redact_secrets
from security.sqlite_backup import (
    backup_sqlite_database,
    restore_sqlite_database,
)


class SQLiteLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = os.path.join(self.temp_dir.name, "lifecycle.sqlite3")
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "sqlite-lifecycle-test",
                "DATABASE": self.database_path,
                "RATE_LIMIT": 500,
                "ML_MODEL_PATH": os.path.join(self.temp_dir.name, "missing.joblib"),
            }
        )
        with self.app.app_context():
            init_db()

    def tearDown(self):
        self.temp_dir.cleanup()

    def track_connections(self):
        connections = []
        real_connect = sqlite3.connect

        def connect(*args, **kwargs):
            db = real_connect(*args, **kwargs)
            connections.append(db)
            return db

        return connections, connect

    def assert_connections_closed(self, connections):
        self.assertTrue(connections)
        for db in connections:
            with self.subTest(connection=db):
                with self.assertRaises(sqlite3.ProgrammingError):
                    db.execute("SELECT 1")

    def test_request_connections_close_after_success_and_early_return(self):
        connections, connect = self.track_connections()
        with patch("database.sqlite3.connect", side_effect=connect):
            response = self.app.test_client().get("/dashboard")

        self.assertEqual(response.status_code, 302)
        self.assert_connections_closed(connections)

    def test_request_connection_closes_after_view_exception(self):
        @self.app.get("/test-connection-failure")
        def fail_after_opening_connection():
            get_db().execute("SELECT 1")
            raise RuntimeError("expected test failure")

        connections, connect = self.track_connections()
        with patch("database.sqlite3.connect", side_effect=connect):
            with self.assertRaisesRegex(RuntimeError, "expected test failure"):
                self.app.test_client().get("/test-connection-failure")

        self.assert_connections_closed(connections)

    def test_app_context_keeps_one_connection_open_then_rolls_back_on_exit(self):
        with self.assertRaisesRegex(RuntimeError, "abort transaction"):
            with self.app.app_context():
                db = get_db()
                self.assertIs(db, get_db())
                db.execute(
                    "INSERT INTO demo_documents (title, content) VALUES (?, ?)",
                    ("uncommitted lifecycle fixture", "must roll back"),
                )
                self.assertEqual(
                    db.execute(
                        "SELECT COUNT(*) FROM demo_documents WHERE title = ?",
                        ("uncommitted lifecycle fixture",),
                    ).fetchone()[0],
                    1,
                )
                raise RuntimeError("abort transaction")

        with closing(sqlite3.connect(self.database_path)) as db:
            count = db.execute(
                "SELECT COUNT(*) FROM demo_documents WHERE title = ?",
                ("uncommitted lifecycle fixture",),
            ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_customer_demo_setup_and_request_connections_are_closed(self):
        demo_db = os.path.join(self.temp_dir.name, "customer-demo.sqlite3")
        connections = []
        real_connect = sqlite3.connect

        def connect(*args, **kwargs):
            db = real_connect(*args, **kwargs)
            connections.append(db)
            return db

        with patch("demo_app.app.sqlite3.connect", side_effect=connect):
            demo_app = create_demo_app(
                {
                    "TESTING": True,
                    "SECRET_KEY": "customer-demo-lifecycle",
                    "CUSTOMER_APP_DATABASE": demo_db,
                }
            )
            response = demo_app.test_client().get("/")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(connections), 2)
        self.assert_connections_closed(connections)


class ProductionConfigurationTests(unittest.TestCase):
    def create_test_app(self, **overrides):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        config = {
            "TESTING": True,
            "SECRET_KEY": "production-config-test",
            "DATABASE": os.path.join(temp_dir.name, "config.sqlite3"),
            "ML_MODEL_PATH": os.path.join(temp_dir.name, "missing.joblib"),
        }
        config.update(overrides)
        app = create_app(config)
        with app.app_context():
            init_db()
        return app

    def test_production_configuration_requires_explicit_secure_settings(self):
        config = {
            "ENVIRONMENT": "production",
            "SECRET_KEY_CONFIGURED": True,
            "SECRET_KEY": "s" * 32,
            "DEBUG": False,
            "SESSION_COOKIE_SECURE": True,
            "TRUSTED_HOSTS": ["shield.example.test"],
            "RATE_LIMIT_BACKEND": "redis",
            "REDIS_URL": "redis://localhost:6379/0",
            "TRUSTED_PROXY_HOPS": 1,
            "TRUSTED_PROXY_CIDRS": ["127.0.0.1/32"],
            "DEMO_MODE": False,
            "EMAIL_PROVIDER": "smtp",
            "SMTP_HOST": "mail.example.test",
            "SMTP_PORT": 587,
            "EMAIL_FROM": "noreply@example.test",
            "SMTP_USE_TLS": True,
            "PUBLIC_BASE_URL": "https://shield.example.test",
        }
        validate_production_config(config)

        for name, value in (
            ("SECRET_KEY_CONFIGURED", False),
            ("DEBUG", True),
            ("SESSION_COOKIE_SECURE", False),
            ("TRUSTED_HOSTS", None),
            ("TRUSTED_HOSTS", ["*"]),
            ("RATE_LIMIT_BACKEND", "memory"),
            ("REDIS_URL", None),
            ("REDIS_URL", "redis://redis.example.test:6379/0"),
            ("DEMO_MODE", True),
            ("EMAIL_PROVIDER", "none"),
            ("SMTP_USE_TLS", False),
            ("PUBLIC_BASE_URL", "http://shield.example.test"),
            ("TRUSTED_PROXY_CIDRS", ["0.0.0.0/0"]),
        ):
            with self.subTest(setting=name):
                invalid_config = dict(config)
                invalid_config[name] = value
                with self.assertRaises(RuntimeError):
                    validate_production_config(invalid_config)

    def test_production_app_rejects_untrusted_or_missing_settings(self):
        with self.assertRaisesRegex(RuntimeError, "SECRET_KEY must be set"):
            create_app(
                {
                    "ENVIRONMENT": "production",
                    "SECRET_KEY": "s" * 32,
                    "DEBUG": False,
                    "SESSION_COOKIE_SECURE": True,
                    "TRUSTED_HOSTS": ["shield.example.test"],
                    "RATE_LIMIT_BACKEND": "redis",
                    "REDIS_URL": "redis://localhost:6379/0",
                }
            )

    def test_production_configuration_blocks_werkzeug_development_server(self):
        config = {
            "TESTING": True,
            "ENVIRONMENT": "production",
            "SECRET_KEY_CONFIGURED": True,
            "SECRET_KEY": "p" * 32,
            "DEBUG": False,
            "SESSION_COOKIE_SECURE": True,
            "TRUSTED_HOSTS": ["shield.example.test"],
            "RATE_LIMIT_BACKEND": "redis",
            "REDIS_URL": "redis://localhost:6379/0",
            "TRUSTED_PROXY_HOPS": 0,
            "DEMO_MODE": False,
            "EMAIL_PROVIDER": "smtp",
            "SMTP_HOST": "mail.example.test",
            "SMTP_PORT": 587,
            "EMAIL_FROM": "noreply@example.test",
            "SMTP_USE_TLS": True,
            "PUBLIC_BASE_URL": "https://shield.example.test",
            "ML_MODEL_PATH": os.path.join(
                tempfile.gettempdir(), "missing-cybershield-model.joblib"
            ),
        }
        with patch(
            "app.create_rate_limit_backends",
            return_value=(None, None, None, None),
        ):
            app = create_app(config)
        response = app.test_client().get(
            "/",
            headers={"Host": "shield.example.test"},
            environ_overrides={"SERVER_SOFTWARE": "Werkzeug/3.1.0"},
        )
        self.assertEqual(response.status_code, 503)
        self.assertIn(b"development server is disabled", response.data)

    def test_trusted_host_validation_rejects_unknown_host(self):
        app = self.create_test_app(
            TRUSTED_HOSTS=["allowed.example.test"],
        )
        response = app.test_client().get(
            "/", headers={"Host": "attacker.example.test"}
        )
        self.assertEqual(response.status_code, 400)

    def test_proxy_headers_are_trusted_only_when_hop_count_is_configured(self):
        app = self.create_test_app(
            TRUSTED_PROXY_HOPS=1,
            TRUSTED_PROXY_CIDRS=["10.0.0.0/8"],
        )
        app.add_url_rule(
            "/proxy-info",
            view_func=lambda: {
                "remote_addr": request.remote_addr,
                "is_secure": request.is_secure,
            },
        )
        response = app.test_client().get(
            "/proxy-info",
            environ_overrides={"REMOTE_ADDR": "10.0.0.2"},
            headers={
                "X-Forwarded-For": "203.0.113.8",
                "X-Forwarded-Proto": "https",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json, {"remote_addr": "203.0.113.8", "is_secure": True})

        untrusted = app.test_client().get(
            "/proxy-info",
            environ_overrides={"REMOTE_ADDR": "192.0.2.9"},
            headers={
                "X-Forwarded-For": "203.0.113.8",
                "X-Forwarded-Proto": "https",
            },
        )
        self.assertEqual(
            untrusted.json,
            {"remote_addr": "192.0.2.9", "is_secure": False},
        )
        app.config["ENVIRONMENT"] = "production"
        secure_response = app.test_client().get(
            "/proxy-info",
            environ_overrides={"REMOTE_ADDR": "10.0.0.2"},
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(
            secure_response.headers["Strict-Transport-Security"],
            "max-age=31536000",
        )

    @unittest.skipUnless(
        importlib.util.find_spec("redis"),
        "The Redis failure path requires the optional redis-py package.",
    )
    def test_rate_limit_backend_failure_returns_service_unavailable(self):
        import redis

        class FailingRedisClient:
            def eval(self, *_args):
                raise redis.exceptions.ConnectionError("do not expose this detail")

            def ping(self):
                raise redis.exceptions.ConnectionError("do not expose this detail")

        app = self.create_test_app()
        app.extensions["rate_limiter"] = RedisRateLimiter(
            FailingRedisClient(), 1, 60, "test:request"
        )
        app.config["RATE_LIMIT_BACKEND"] = "redis"
        with self.assertLogs("app", level="ERROR") as captured:
            response = app.test_client().get("/login")
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("do not expose this detail", "\n".join(captured.output))
        readiness = app.test_client().get("/health/ready")
        self.assertEqual(readiness.status_code, 503)
        self.assertEqual(readiness.json, {"status": "not_ready"})

    def test_health_endpoints_report_liveness_and_dependency_readiness(self):
        app = self.create_test_app()
        client = app.test_client()

        live = client.get("/health/live")
        self.assertEqual(live.status_code, 200)
        self.assertEqual(live.json, {"status": "ok"})
        self.assertTrue(live.headers["X-Request-ID"])

        ready = client.get("/health/ready")
        self.assertEqual(ready.status_code, 200)
        self.assertEqual(ready.json, {"status": "ready"})

        with tempfile.TemporaryDirectory() as empty_dir:
            uninitialized_app = create_app(
                {
                    "TESTING": True,
                    "SECRET_KEY": "health-readiness-test",
                    "DATABASE": os.path.join(
                        empty_dir, "uninitialized.sqlite3"
                    ),
                    "ML_MODEL_PATH": os.path.join(
                        empty_dir, "missing-model.joblib"
                    ),
                }
            )
            not_ready = uninitialized_app.test_client().get("/health/ready")
            self.assertEqual(not_ready.status_code, 503)
            self.assertEqual(not_ready.json, {"status": "not_ready"})
            self.assertFalse(os.path.exists(uninitialized_app.config["DATABASE"]))

    def test_log_redaction_removes_credentials_and_connection_secrets(self):
        message = (
            'Authorization: Bearer bearer-secret '
            'CYBERSHIELD_API_TOKEN=cs_live_0123456789abcdef '
            '{"password":"password-secret"} '
            'redis://operator:redis-secret@cache.example.test:6379/0'
        )
        redacted = redact_secrets(message)
        for secret in (
            "bearer-secret",
            "cs_live_0123456789abcdef",
            "password-secret",
            "operator:redis-secret",
        ):
            self.assertNotIn(secret, redacted)

    def test_internal_errors_are_generic_and_exception_logs_redact_tokens(self):
        app = self.create_test_app()
        app.config["PROPAGATE_EXCEPTIONS"] = False

        @app.get("/internal-error")
        def internal_error():
            raise RuntimeError("Authorization: Bearer runtime-error-secret")

        handler = next(
            handler
            for handler in app.logger.handlers
            if getattr(handler, "_cybershield_json", False)
        )
        log_output = io.StringIO()
        original_stream = handler.setStream(log_output)
        try:
            response = app.test_client().get("/internal-error")
        finally:
            handler.setStream(original_stream)
        self.assertEqual(response.status_code, 500)
        self.assertNotIn(b"runtime-error-secret", response.data)
        self.assertNotIn("runtime-error-secret", log_output.getvalue())
        self.assertIn(b"An unexpected error occurred", response.data)

    def test_sqlite_backup_and_restore_validate_and_never_overwrite(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        app = self.create_test_app(
            DATABASE=os.path.join(temp_dir.name, "source.sqlite3")
        )
        source_path = app.config["DATABASE"]
        backup_path = os.path.join(temp_dir.name, "backup.sqlite3")
        restore_path = os.path.join(temp_dir.name, "restored.sqlite3")
        with app.app_context():
            get_db().execute(
                "INSERT INTO demo_documents (title, content) VALUES (?, ?)",
                ("backup fixture", "preserved"),
            )
            get_db().commit()

        runner = app.test_cli_runner()
        backup_result = runner.invoke(
            args=["backup-db", backup_path]
        )
        self.assertEqual(backup_result.exit_code, 0, backup_result.output)
        self.assertEqual(os.stat(backup_path).st_mode & 0o777, 0o600)
        restore_result = runner.invoke(
            args=["restore-db", backup_path, "--destination", restore_path]
        )
        self.assertEqual(restore_result.exit_code, 0, restore_result.output)
        self.assertEqual(os.stat(restore_path).st_mode & 0o777, 0o600)
        with closing(sqlite3.connect(restore_path)) as restored:
            row = restored.execute(
                "SELECT content FROM demo_documents WHERE title = ?",
                ("backup fixture",),
            ).fetchone()
            self.assertEqual(row[0], "preserved")
            self.assertEqual(
                restored.execute("PRAGMA integrity_check").fetchone()[0],
                "ok",
            )

        with self.assertRaises(FileExistsError):
            backup_sqlite_database(source_path, backup_path)
        with self.assertRaises(FileExistsError):
            restore_sqlite_database(backup_path, restore_path)


if __name__ == "__main__":
    unittest.main()
