import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app
from database import DEMO_USERS, init_db, log_event
from security.ml_classifier import load_classifier, train_and_evaluate


class CyberShieldAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model_dir = tempfile.TemporaryDirectory()
        cls.model_path = os.path.join(cls.model_dir.name, "test-model.joblib")
        train_and_evaluate(model_path=Path(cls.model_path))

    @classmethod
    def tearDownClass(cls):
        cls.model_dir.cleanup()

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = os.path.join(self.temp_dir.name, "test.sqlite3")
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret-key",
                "DATABASE": self.database_path,
                "REQUIRE_LOGIN": True,
                "RATE_LIMIT": 100,
                "RATE_LIMIT_WINDOW": 60,
                "FAILED_LOGIN_LIMIT": 3,
                "ML_MODEL_PATH": os.path.join(self.temp_dir.name, "not-trained.joblib"),
            }
        )
        self.client = self.app.test_client()
        with self.app.app_context():
            init_db()

    def tearDown(self):
        self.temp_dir.cleanup()

    def csrf(self):
        response = self.client.get("/login")
        self.assertEqual(response.status_code, 200)
        with self.client.session_transaction() as session:
            return session["csrf_token"]

    def login(self):
        token = self.csrf()
        username, password = DEMO_USERS[0]
        return self.client.post(
            "/login",
            data={"csrf_token": token, "username": username, "password": password},
            follow_redirects=True,
        )

    def events(self):
        with sqlite3.connect(self.database_path) as db:
            db.row_factory = sqlite3.Row
            return db.execute(
                "SELECT * FROM security_events ORDER BY id"
            ).fetchall()

    def seed_event(self, event_type, risk_level, action_taken, reason):
        with self.app.app_context():
            log_event(
                event_type=event_type,
                risk_level=risk_level,
                detection_reason=reason,
                action_taken=action_taken,
                request_summary={"method": "GET", "path": "/fixture", "parameter_count": 0},
            )

    def test_valid_login_and_benign_search(self):
        response = self.login()
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Security dashboard", response.data)
        token = self.csrf()
        response = self.client.post(
            "/search",
            data={"csrf_token": token, "query": "security"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Security basics", response.data)
        self.assertIn("Content-Security-Policy", response.headers)

    def test_sql_injection_is_rejected_before_query(self):
        self.login()
        token = self.csrf()
        response = self.client.post(
            "/search",
            data={"csrf_token": token, "query": "' OR '1'='1"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"rejected by the local protection rules", response.data)
        self.assertEqual(self.events()[-1]["event_type"], "sql_injection_attempt")

    def test_xss_payload_is_rejected_and_never_reflected(self):
        self.login()
        token = self.csrf()
        payload = "<script>alert(1)</script>"
        response = self.client.post(
            "/search", data={"csrf_token": token, "query": payload}
        )
        self.assertEqual(response.status_code, 400)
        self.assertNotIn(payload.encode(), response.data)
        self.assertEqual(self.events()[-1]["event_type"], "xss_attempt")

    def test_rate_limiting_rejects_excess_requests(self):
        limited_app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret-key",
                "DATABASE": self.database_path,
                "REQUIRE_LOGIN": True,
                "RATE_LIMIT": 2,
                "RATE_LIMIT_WINDOW": 60,
            }
        )
        client = limited_app.test_client()
        self.assertEqual(client.get("/login").status_code, 200)
        self.assertEqual(client.get("/login").status_code, 200)
        response = client.get("/login")
        self.assertEqual(response.status_code, 429)
        self.assertEqual(self.events()[-1]["event_type"], "rate_limit_exceeded")

    def test_search_uses_bound_parameters_and_escapes_output(self):
        self.login()
        token = self.csrf()
        response = self.client.post(
            "/search",
            data={"csrf_token": token, "query": "<b>safe text</b>"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"<b>safe text</b>", response.data)
        with sqlite3.connect(self.database_path) as db:
            rows = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        self.assertEqual(rows, len(DEMO_USERS))

    def test_security_event_logs_sanitized_metadata_not_credentials(self):
        token = self.csrf()
        username, password = DEMO_USERS[0]
        self.client.post(
            "/login",
            data={"csrf_token": token, "username": username, "password": password},
        )
        event = self.events()[-1]
        summary = json.loads(event["request_summary"])
        self.assertEqual(event["event_type"], "authentication_success")
        self.assertEqual(summary["path"], "/login")
        self.assertEqual(summary["parameter_count"], 3)
        stored = json.dumps(dict(event))
        self.assertNotIn(password, stored)
        self.assertNotIn("csrf_token", stored)
        self.assertNotIn("password", stored)

    def test_unauthorized_access_is_rejected(self):
        response = self.client.get("/search")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/login")
        self.assertEqual(self.client.get("/test-lab").status_code, 401)

    def test_failed_logins_are_logged_without_passwords(self):
        token = self.csrf()
        response = self.client.post(
            "/login",
            data={"csrf_token": token, "username": "demo", "password": "not-the-password"},
        )
        self.assertEqual(response.status_code, 401)
        event = self.events()[-1]
        self.assertEqual(event["event_type"], "authentication_failure")
        self.assertNotIn("not-the-password", json.dumps(dict(event)))

    def test_repeated_failed_logins_trigger_temporary_block(self):
        token = self.csrf()
        for _ in range(3):
            response = self.client.post(
                "/login",
                data={
                    "csrf_token": token,
                    "username": "demo",
                    "password": "incorrect",
                },
            )
            self.assertEqual(response.status_code, 401)
        self.assertEqual(self.events()[-1]["event_type"], "repeated_failed_logins")
        blocked = self.client.post(
            "/login",
            data={"csrf_token": token, "username": "demo", "password": "incorrect"},
        )
        self.assertEqual(blocked.status_code, 429)
        self.assertEqual(self.events()[-1]["action_taken"], "blocked")

    def test_missing_csrf_token_is_rejected(self):
        response = self.client.post(
            "/login", data={"username": "demo", "password": "anything"}
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.events()[-1]["event_type"], "csrf_rejected")

    def test_test_lab_reports_missing_model_without_breaking_rule_controls(self):
        self.login()
        response = self.client.get("/test-lab")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'id="classifier-heading">Classify locally', response.data)
        self.assertIn(b'id="sample_id" name="sample_id"', response.data)
        self.assertIn(b'value="benign_search"', response.data)
        self.assertIn(b'value="sqli_or"', response.data)
        self.assertIn(b'value="xss_script"', response.data)
        self.assertIn(b'>Classify locally', response.data)
        self.assertNotIn(b'disabled', response.data)
        self.assertIn(b"MODEL UNAVAILABLE", response.data)
        self.assertIn(b"RULE-BASED ENFORCEMENT", response.data)
        token = self.csrf()
        blocked = self.client.post(
            "/search",
            data={"csrf_token": token, "query": "' OR '1'='1"},
        )
        self.assertEqual(blocked.status_code, 400)
        self.assertEqual(self.events()[-1]["event_type"], "sql_injection_attempt")

    def test_test_lab_accepts_only_allowlisted_sample_ids(self):
        self.login()
        token = self.csrf()
        response = self.client.post(
            "/test-lab",
            data={"csrf_token": token, "sample_id": "attacker-controlled-text"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Choose one of the built-in synthetic examples", response.data)

    def test_test_lab_classifies_allowlisted_sample_with_model_probabilities(self):
        self.login()
        self.app.extensions["ml_classifier"] = load_classifier(Path(self.model_path))
        token = self.csrf()
        response = self.client.post(
            "/test-lab",
            data={"csrf_token": token, "sample_id": "sqli_or"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Predicted category", response.data)
        self.assertIn(b"Sqli Like", response.data)
        self.assertIn(b"Rule-based detector", response.data)
        self.assertIn(b"model probability", response.data)
        self.assertIn(b"not calibrated security confidence", response.data)

    def test_test_lab_classification_still_requires_authentication_and_csrf(self):
        anonymous_token = self.csrf()
        unauthenticated = self.client.post(
            "/test-lab",
            data={"csrf_token": anonymous_token, "sample_id": "benign_search"},
        )
        self.assertEqual(unauthenticated.status_code, 401)
        self.login()
        missing_token = self.client.post(
            "/test-lab", data={"sample_id": "benign_search"}
        )
        self.assertEqual(missing_token.status_code, 400)
        self.assertEqual(self.events()[-1]["event_type"], "csrf_rejected")

    def test_dashboard_uses_actual_sqlite_monitoring_statistics(self):
        self.login()
        with self.app.app_context():
            database = sqlite3.connect(self.database_path)
            database.execute("DELETE FROM security_events")
            database.commit()
            database.close()
        self.seed_event("normal_search", "low", "allowed", "Benign request.")
        self.seed_event("dashboard_view", "low", "allowed", "Dashboard viewed.")
        self.seed_event("sql_injection_attempt", "high", "blocked", "Rule match.")
        self.seed_event("rate_limit_exceeded", "medium", "rejected", "Rate cap.")

        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'id="total-requests">4', response.data)
        self.assertIn(b'id="suspicious-events">2', response.data)
        self.assertIn(b'id="blocked-requests">2', response.data)
        self.assertIn(b'id="risk-count-low">2', response.data)
        self.assertIn(b'id="risk-count-medium">1', response.data)
        self.assertIn(b'id="risk-count-high">1', response.data)
        self.assertIn(b"sql injection attempt", response.data.lower())

    def test_monitoring_endpoint_refreshes_from_database_without_logging_poll(self):
        self.login()
        self.seed_event("first_event", "low", "allowed", "First row.")
        first_response = self.client.get("/api/dashboard-data")
        self.assertEqual(first_response.status_code, 200)
        first_snapshot = first_response.get_json()
        self.assertEqual(first_snapshot["totals"]["total"], len(self.events()))
        initial_count = first_snapshot["totals"]["total"]
        self.assertEqual(first_snapshot["events"][0]["event_type"], "first_event")

        self.seed_event("second_event", "high", "blocked", "Second row.")
        second_response = self.client.get("/api/dashboard-data")
        second_snapshot = second_response.get_json()
        self.assertEqual(second_snapshot["totals"]["total"], initial_count + 1)
        self.assertEqual(second_snapshot["totals"]["suspicious"], 1)
        self.assertEqual(second_snapshot["totals"]["blocked"], 1)
        self.assertEqual(second_snapshot["risk_counts"]["high"], 1)
        self.assertEqual(second_snapshot["events"][0]["event_type"], "second_event")
        self.assertEqual(len(self.events()), initial_count + 1)

    def test_monitoring_endpoint_requires_authentication(self):
        response = self.client.get("/api/dashboard-data")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json(), {"error": "Authentication required."})
        self.assertEqual(len(self.events()), 0)

    def test_dashboard_page_wires_refresh_and_javascript_reports_failures(self):
        self.login()
        response = self.client.get("/dashboard")
        self.assertIn(b'data-dashboard-refresh="/api/dashboard-data"', response.data)
        self.assertIn(b'id="dashboard-refresh-error"', response.data)
        script = self.client.get("/static/js/dashboard.js")
        try:
            self.assertEqual(script.status_code, 200)
            self.assertIn(b"setInterval(refreshDashboard, 15000)", script.data)
            self.assertIn(b"Dashboard refresh failed.", script.data)
        finally:
            script.close()

    def test_test_lab_compares_rule_and_actual_model_for_allowlisted_samples(self):
        self.login()
        self.app.extensions["ml_classifier"] = load_classifier(Path(self.model_path))
        response = self.client.get("/test-lab")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Rule versus ML comparison", response.data)
        self.assertIn(b"RULE-BASED DETECTOR", response.data)
        self.assertIn(b"LOCAL ML MODEL", response.data)
        self.assertIn(b"Benign", response.data)
        self.assertIn(b"Sqli Like", response.data)
        self.assertIn(b"Xss Like", response.data)
        self.assertIn(b"No signature match", response.data)
        self.assertEqual(response.data.count(b"class=\"model-prediction\""), 3)
        self.assertEqual(response.data.count(b"class=\"comparison-probabilities\""), 3)


if __name__ == "__main__":
    unittest.main()
