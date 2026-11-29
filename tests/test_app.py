import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from app import create_app
from database import DEMO_USERS, get_db, init_db, log_event
from repositories import add_organization_member, get_membership, set_membership_audience
from security.ml_classifier import load_classifier, train_and_evaluate
from werkzeug.security import generate_password_hash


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

    def login_as(self, client, username, password):
        response = client.get("/login")
        self.assertEqual(response.status_code, 200)
        with client.session_transaction() as session:
            token = session["csrf_token"]
        return client.post(
            "/login",
            data={"csrf_token": token, "username": username, "password": password},
            follow_redirects=True,
        )

    def events(self):
        with closing(sqlite3.connect(self.database_path)) as db, db:
            db.row_factory = sqlite3.Row
            return db.execute(
                "SELECT * FROM security_events ORDER BY id"
            ).fetchall()

    def events_for_organization(self, organization_id):
        with closing(sqlite3.connect(self.database_path)) as db, db:
            return db.execute(
                "SELECT COUNT(*) FROM security_events WHERE organization_id = ?",
                (organization_id,),
            ).fetchone()[0]

    def seed_event(self, event_type, risk_level, action_taken, reason):
        with self.client.session_transaction() as session:
            organization_id = session.get("active_organization_id")
            user_id = session.get("user_id")
        with self.app.app_context():
            membership = get_membership(get_db(), user_id, organization_id)
            log_event(
                event_type=event_type,
                risk_level=risk_level,
                detection_reason=reason,
                action_taken=action_taken,
                request_summary={"method": "GET", "path": "/fixture", "parameter_count": 0},
                membership=membership,
                user_id=user_id,
            )

    def test_public_homepage_renders_and_links_into_existing_flows(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"See the signal.", response.data)
        self.assertIn(b"Explore Platform", response.data)
        self.assertIn(b"Enter Dashboard", response.data)
        self.assertIn(b"local defensive demonstration", response.data.lower())
        self.assertIn(b"static/homepage/homepage.css", response.data)
        self.assertIn(b"static/homepage/homepage.js", response.data)
        self.assertIn("Content-Security-Policy", response.headers)

    def test_authenticated_home_route_keeps_dashboard_redirect(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 1
            session["username"] = "demo"
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/dashboard")

    def test_valid_login_and_benign_search(self):
        response = self.login()
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Welcome back, demo", response.data)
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
        with closing(sqlite3.connect(self.database_path)) as db, db:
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
        self.assertIn(b"Test safely.", response.data)
        self.assertIn(b"SQL INJECTION EXAMPLE", response.data)
        self.assertIn(b"XSS EXAMPLE", response.data)
        self.assertIn(b"Security Search", response.data)
        self.assertIn(b"Dashboard", response.data)
        self.assertIn(b'id="classifier-heading">Classify a sample', response.data)
        self.assertIn(b'id="sample_id" name="sample_id"', response.data)
        self.assertIn(b'value="benign_search"', response.data)
        self.assertIn(b'value="sqli_or"', response.data)
        self.assertIn(b'value="xss_script"', response.data)
        self.assertIn(b'>Classify locally', response.data)
        self.assertNotIn(b'disabled', response.data)
        self.assertIn(b"MODEL UNAVAILABLE", response.data)
        self.assertIn(b"RULE-BASED DETECTOR", response.data)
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
        event = self.events()[-1]
        self.assertEqual(event["event_type"], "ml_advisory_prediction")
        self.assertEqual(event["source"], "ml_advisory")
        advisory_metadata = json.loads(event["request_summary"])
        self.assertEqual(advisory_metadata["sample_id"], "sqli_or")
        self.assertEqual(advisory_metadata["predicted_class"], "sqli_like")
        self.assertNotIn("probabilities", advisory_metadata)
        with closing(sqlite3.connect(self.database_path)) as db, db:
            finding_count = db.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        self.assertEqual(finding_count, 0)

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

    def test_versioned_migrations_adopt_legacy_database_without_data_loss(self):
        legacy_dir = tempfile.TemporaryDirectory()
        self.addCleanup(legacy_dir.cleanup)
        legacy_path = os.path.join(legacy_dir.name, "legacy.sqlite3")
        legacy_hash = generate_password_hash("legacy-password")
        with closing(sqlite3.connect(legacy_path)) as db, db:
            db.executescript(
                """
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL
                );
                CREATE TABLE demo_documents (
                    id INTEGER PRIMARY KEY,
                    title TEXT NOT NULL,
                    content TEXT NOT NULL
                );
                CREATE TABLE security_events (
                    id INTEGER PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    risk_level TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
                    detection_reason TEXT NOT NULL,
                    action_taken TEXT NOT NULL,
                    request_summary TEXT NOT NULL
                );
                """
            )
            db.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                ("legacy-user", legacy_hash),
            )
            db.execute(
                """
                INSERT INTO security_events
                    (event_type, occurred_at, risk_level, detection_reason,
                     action_taken, request_summary)
                VALUES ('legacy_event', '2026-01-01T00:00:00+00:00', 'low',
                        'Preserved legacy event.', 'allowed', '{}')
                """
            )
            db.commit()

        legacy_app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "migration-test-secret",
                "DATABASE": legacy_path,
                "ML_MODEL_PATH": os.path.join(legacy_dir.name, "missing-model.joblib"),
            }
        )
        with legacy_app.app_context():
            init_db()
            init_db()

        with closing(sqlite3.connect(legacy_path)) as db, db:
            versions = db.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            ).fetchall()
            preserved_user = db.execute(
                "SELECT password_hash FROM users WHERE username = 'legacy-user'"
            ).fetchone()
            preserved_event = db.execute(
                "SELECT event_type, organization_id, source, rule_version, provenance "
                "FROM security_events "
                "WHERE event_type = 'legacy_event'"
            ).fetchone()
            organization_count = db.execute(
                "SELECT COUNT(*) FROM organizations"
            ).fetchone()[0]

        self.assertEqual(versions, [(1,), (2,), (3,), (4,), (5,), (6,), (7,)])
        self.assertEqual(preserved_user, (legacy_hash,))
        self.assertEqual(preserved_event[0], "legacy_event")
        self.assertIsNotNone(preserved_event[1])
        self.assertEqual(preserved_event[2], "flask_app")
        self.assertIsNone(preserved_event[3])
        self.assertEqual(preserved_event[4], "{}")
        self.assertEqual(organization_count, 1)

    def test_workspace_creation_switching_and_audience_are_separate_from_role(self):
        self.login()
        token = self.csrf()
        response = self.client.post(
            "/organizations",
            data={
                "csrf_token": token,
                "name": "Developer Workspace",
                "audience": "developer",
            },
        )
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as session:
            organization_id = session["active_organization_id"]
        with self.app.app_context():
            membership = get_membership(
                get_db(), 1, organization_id
            )
            self.assertEqual(membership["role"], "owner")
            self.assertEqual(membership["audience"], "developer")

        response = self.client.post(
            "/organizations/active",
            data={"organization_id": str(organization_id)},
        )
        self.assertEqual(response.status_code, 400)

        response = self.client.post(
            f"/organizations/{organization_id}/audience",
            data={"csrf_token": token, "audience": "small_business"},
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            membership = get_membership(
                get_db(), 1, organization_id
            )
            self.assertEqual(membership["role"], "owner")
            self.assertEqual(membership["audience"], "small_business")

    def test_workspace_switch_and_dashboard_are_tenant_scoped(self):
        self.login()
        with self.client.session_transaction() as session:
            default_organization_id = session["active_organization_id"]
        self.seed_event("default_only_event", "low", "allowed", "Default workspace.")
        token = self.csrf()
        self.client.post(
            "/organizations",
            data={
                "csrf_token": token,
                "name": "Private Workspace",
                "audience": "developer",
            },
        )
        with self.client.session_transaction() as session:
            private_organization_id = session["active_organization_id"]
        self.seed_event("private_only_event", "high", "blocked", "Private workspace.")

        private_snapshot = self.client.get("/api/dashboard-data").get_json()
        self.assertTrue(
            any(event["event_type"] == "private_only_event" for event in private_snapshot["events"])
        )
        self.assertFalse(
            any(event["event_type"] == "default_only_event" for event in private_snapshot["events"])
        )

        response = self.client.post(
            "/organizations/active",
            data={
                "csrf_token": token,
                "organization_id": str(default_organization_id),
            },
        )
        self.assertEqual(response.status_code, 302)
        default_snapshot = self.client.get("/api/dashboard-data").get_json()
        self.assertTrue(
            any(event["event_type"] == "default_only_event" for event in default_snapshot["events"])
        )
        self.assertFalse(
            any(event["event_type"] == "private_only_event" for event in default_snapshot["events"])
        )

        other_client = self.app.test_client()
        _, analyst_password = DEMO_USERS[1]
        self.login_as(other_client, "analyst", analyst_password)
        response = other_client.post(
            "/organizations/active",
            data={
                "csrf_token": self.csrf_for(other_client),
                "organization_id": str(private_organization_id),
            },
        )
        self.assertEqual(response.status_code, 404)
        with other_client.session_transaction() as session:
            self.assertEqual(session["active_organization_id"], default_organization_id)
        response = other_client.post(
            f"/organizations/{private_organization_id}/members",
            data={
                "csrf_token": self.csrf_for(other_client),
                "username": "demo",
                "role": "viewer",
            },
        )
        self.assertEqual(response.status_code, 404)
        other_snapshot = other_client.get("/api/dashboard-data").get_json()
        self.assertFalse(
            any(event["event_type"] == "private_only_event" for event in other_snapshot["events"])
        )

    def test_workspace_management_events_use_the_authorized_target_workspace(self):
        self.login()
        token = self.csrf()
        with self.client.session_transaction() as session:
            default_organization_id = session["active_organization_id"]
        self.client.post(
            "/organizations",
            data={
                "csrf_token": token,
                "name": "Target Workspace",
                "audience": "developer",
            },
        )
        with self.client.session_transaction() as session:
            target_organization_id = session["active_organization_id"]
        self.client.post(
            "/organizations/active",
            data={
                "csrf_token": token,
                "organization_id": str(default_organization_id),
            },
        )

        response = self.client.post(
            f"/organizations/{target_organization_id}/members",
            data={
                "csrf_token": token,
                "username": "analyst",
                "role": "viewer",
            },
        )
        self.assertEqual(response.status_code, 302)
        with closing(sqlite3.connect(self.database_path)) as db, db:
            latest = db.execute(
                """
                SELECT organization_id, request_summary
                FROM security_events
                ORDER BY id DESC LIMIT 1
                """
            ).fetchone()
        self.assertEqual(latest[0], target_organization_id)
        self.assertEqual(
            json.loads(latest[1])["path"],
            "/organizations/<int:organization_id>/members",
        )

    def test_findings_routes_are_scoped_and_status_changes_keep_evidence(self):
        self.login()
        token = self.csrf()
        with self.client.session_transaction() as session:
            default_organization_id = session["active_organization_id"]
        self.client.post(
            "/organizations",
            data={
                "csrf_token": token,
                "name": "Findings Workspace",
                "audience": "developer",
            },
        )
        with self.client.session_transaction() as session:
            findings_organization_id = session["active_organization_id"]
        response = self.client.post(
            "/search",
            data={"csrf_token": token, "query": "' OR '1'='1"},
        )
        self.assertEqual(response.status_code, 400)
        with self.app.app_context():
            finding = get_db().execute(
                "SELECT public_id, id FROM findings WHERE organization_id = ?",
                (findings_organization_id,),
            ).fetchone()
            public_id = finding["public_id"]
            finding_id = finding["id"]

        missing_csrf = self.client.post(
            f"/findings/{public_id}/status",
            data={"status": "acknowledged"},
        )
        self.assertEqual(missing_csrf.status_code, 400)
        page = self.client.get("/findings")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Sql Injection Attempt", page.data)
        updated = self.client.post(
            f"/findings/{public_id}/status",
            data={"csrf_token": token, "status": "acknowledged"},
        )
        self.assertEqual(updated.status_code, 302)
        with self.app.app_context():
            stored = get_db().execute(
                "SELECT status FROM findings WHERE id = ?", (finding_id,)
            ).fetchone()
            history = get_db().execute(
                "SELECT from_status, to_status FROM finding_status_history "
                "WHERE finding_id = ? ORDER BY id",
                (finding_id,),
            ).fetchall()
            evidence_count = get_db().execute(
                "SELECT COUNT(*) FROM finding_evidence WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()[0]
        self.assertEqual(stored["status"], "acknowledged")
        self.assertEqual(
            [(row["from_status"], row["to_status"]) for row in history],
            [(None, "open"), ("open", "acknowledged")],
        )
        self.assertEqual(evidence_count, 1)

        analyst_client = self.app.test_client()
        _, analyst_password = DEMO_USERS[1]
        self.login_as(analyst_client, "analyst", analyst_password)
        self.assertNotIn(b"Sql Injection Attempt", analyst_client.get("/findings").data)
        cross_workspace_update = analyst_client.post(
            f"/findings/{public_id}/status",
            data={
                "csrf_token": self.csrf_for(analyst_client),
                "status": "resolved",
            },
        )
        self.assertEqual(cross_workspace_update.status_code, 404)

        self.client.post(
            "/organizations/active",
            data={
                "csrf_token": token,
                "organization_id": str(default_organization_id),
            },
        )
        self.assertNotIn(b"Sql Injection Attempt", self.client.get("/findings").data)

    def test_audience_views_remain_separate_from_all_workspace_roles(self):
        self.login()
        token = self.csrf()
        with self.client.session_transaction() as session:
            organization_id = session["active_organization_id"]
            user_id = session["user_id"]
        with self.app.app_context():
            get_db().executemany(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                [
                    ("member-user", generate_password_hash("member-password")),
                    ("viewer-user", generate_password_hash("viewer-password")),
                ],
            )
            get_db().commit()
            self.assertTrue(
                add_organization_member(
                    get_db(), organization_id, "member-user", "member"
                )
            )
            self.assertTrue(
                add_organization_member(
                    get_db(), organization_id, "viewer-user", "viewer"
                )
            )
        self.client.post(
            "/search",
            data={"csrf_token": token, "query": "' OR '1'='1"},
        )
        with self.app.app_context():
            public_id = get_db().execute(
                "SELECT public_id FROM findings WHERE organization_id = ?",
                (organization_id,),
            ).fetchone()["public_id"]

        accounts = (
            ("demo", DEMO_USERS[0][1], "owner", user_id),
            ("analyst", DEMO_USERS[1][1], "admin", 2),
            ("member-user", "member-password", "member", None),
            ("viewer-user", "viewer-password", "viewer", None),
        )
        for username, password, expected_role, known_user_id in accounts:
            with self.subTest(role=expected_role):
                client = self.app.test_client()
                self.login_as(client, username, password)
                with client.session_transaction() as session:
                    active_organization_id = session["active_organization_id"]
                    active_user_id = session["user_id"]
                self.assertEqual(active_organization_id, organization_id)
                if known_user_id is not None:
                    self.assertEqual(active_user_id, known_user_id)
                with self.app.app_context():
                    membership = get_membership(
                        get_db(), active_user_id, organization_id
                    )
                    self.assertEqual(membership["role"], expected_role)

                for audience, marker in (
                    ("small_business", b"SMALL BUSINESS WORKSPACE"),
                    ("developer", b"DEVELOPER WORKSPACE"),
                ):
                    with self.subTest(role=expected_role, audience=audience):
                        with self.app.app_context():
                            self.assertTrue(
                                set_membership_audience(
                                    get_db(), active_user_id, organization_id, audience
                                )
                            )
                            membership = get_membership(
                                get_db(), active_user_id, organization_id
                            )
                            self.assertEqual(membership["role"], expected_role)
                            self.assertEqual(membership["audience"], audience)

                        dashboard = client.get("/dashboard")
                        findings = client.get("/findings")
                        self.assertEqual(dashboard.status_code, 200)
                        self.assertEqual(findings.status_code, 200)
                        self.assertIn(marker, dashboard.data)
                        self.assertIn(marker, findings.data)
                        self.assertIn(b"Sql Injection Attempt", findings.data)

                        status_update = client.post(
                            f"/findings/{public_id}/status",
                            data={
                                "csrf_token": self.csrf_for(client),
                                "status": "open",
                            },
                        )
                        if expected_role == "viewer":
                            self.assertEqual(status_update.status_code, 403)
                        else:
                            self.assertEqual(status_update.status_code, 302)

    def test_developer_findings_filters_evidence_and_empty_states(self):
        self.login()
        token = self.csrf()
        with self.client.session_transaction() as session:
            organization_id = session["active_organization_id"]
            user_id = session["user_id"]
        with self.app.app_context():
            self.assertTrue(
                set_membership_audience(
                    get_db(), user_id, organization_id, "developer"
                )
            )

        self.client.post(
            "/search",
            data={"csrf_token": token, "query": "' OR '1'='1"},
        )
        filtered = self.client.get("/findings?status=open&severity=high")
        self.assertEqual(filtered.status_code, 200)
        self.assertIn(b"Finding ID", filtered.data)
        self.assertIn(b"Event evidence", filtered.data)
        self.assertIn(b"RULE", filtered.data)
        self.assertIn(b"REQUEST METADATA", filtered.data)
        self.assertNotIn(b"' OR '1'='1", filtered.data)
        self.assertEqual(
            self.client.get("/findings?status=resolved").status_code, 200
        )
        self.assertIn(b"No findings match these filters", self.client.get(
            "/findings?status=resolved"
        ).data)
        self.assertEqual(
            self.client.get("/findings?status=invalid").status_code, 400
        )
        self.assertEqual(
            self.client.get("/findings?severity=critical").status_code, 400
        )

        with self.app.app_context():
            db = get_db()
            db.execute(
                "DELETE FROM finding_status_history WHERE finding_id IN "
                "(SELECT id FROM findings WHERE organization_id = ?)",
                (organization_id,),
            )
            db.execute(
                "DELETE FROM finding_evidence WHERE organization_id = ?",
                (organization_id,),
            )
            db.execute("DELETE FROM findings WHERE organization_id = ?", (organization_id,))
            db.execute(
                "DELETE FROM security_events WHERE organization_id = ?",
                (organization_id,),
            )
            db.commit()
        empty_dashboard = self.client.get("/dashboard")
        empty_findings = self.client.get("/findings")
        self.assertIn(b"No events recorded yet", empty_dashboard.data)
        self.assertIn(b"No findings match these filters", empty_findings.data)

    def test_business_dashboard_shows_recorded_freshness_source_and_evidence(self):
        self.login()
        token = self.csrf()
        self.seed_event("normal_search", "low", "allowed", "Benign local request.")
        self.client.post(
            "/search",
            data={"csrf_token": token, "query": "' OR '1'='1"},
        )
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Your security overview", response.data)
        self.assertIn(b"Recommended next steps", response.data)
        self.assertIn(b"Application demo", response.data)
        self.assertIn(b"Latest recorded event", response.data)
        self.assertIn(b"Keep database queries parameterized", response.data)
        self.assertIn(b"Security Search", response.data)
        self.assertIn(b"Test Lab", response.data)

    def test_logout_event_keeps_the_verified_workspace_attribution(self):
        self.login()
        token = self.csrf()
        with self.client.session_transaction() as session:
            organization_id = session["active_organization_id"]
        response = self.client.post("/logout", data={"csrf_token": token})
        self.assertEqual(response.status_code, 302)
        with closing(sqlite3.connect(self.database_path)) as db, db:
            row = db.execute(
                """
                SELECT organization_id, request_summary
                FROM security_events ORDER BY id DESC LIMIT 1
                """
            ).fetchone()
        self.assertEqual(row[0], organization_id)
        self.assertEqual(json.loads(row[1])["path"], "/logout")

    def csrf_for(self, client):
        response = client.get("/login")
        self.assertEqual(response.status_code, 200)
        with client.session_transaction() as session:
            return session["csrf_token"]

    def test_workspace_roles_limit_membership_and_writes(self):
        with closing(sqlite3.connect(self.database_path)) as db, db:
            db.executemany(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                [
                    ("member-user", generate_password_hash("member-password")),
                    ("viewer-user", generate_password_hash("viewer-password")),
                ],
            )
            db.commit()
        self.login()
        token = self.csrf()
        self.client.post(
            "/organizations",
            data={
                "csrf_token": token,
                "name": "Role Test Workspace",
                "audience": "small_business",
            },
        )
        with self.client.session_transaction() as session:
            organization_id = session["active_organization_id"]

        for username, role in (("member-user", "member"), ("viewer-user", "viewer")):
            response = self.client.post(
                f"/organizations/{organization_id}/members",
                data={"csrf_token": token, "username": username, "role": role},
            )
            self.assertEqual(response.status_code, 302)
        self.client.post(
            "/search",
            data={"csrf_token": token, "query": "' OR '1'='1"},
        )
        with self.app.app_context():
            finding_id = get_db().execute(
                "SELECT public_id FROM findings WHERE organization_id = ? "
                "ORDER BY id DESC LIMIT 1",
                (organization_id,),
            ).fetchone()["public_id"]

        analyst_client = self.app.test_client()
        _, analyst_password = DEMO_USERS[1]
        self.login_as(analyst_client, "analyst", analyst_password)
        with analyst_client.session_transaction() as session:
            default_organization_id = session["active_organization_id"]
        response = analyst_client.post(
            f"/organizations/{default_organization_id}/members",
            data={
                "csrf_token": self.csrf_for(analyst_client),
                "username": "member-user",
                "role": "admin",
            },
        )
        self.assertEqual(response.status_code, 403)
        response = analyst_client.post(
            f"/organizations/{default_organization_id}/members",
            data={
                "csrf_token": self.csrf_for(analyst_client),
                "username": "member-user",
                "role": "member",
            },
        )
        self.assertEqual(response.status_code, 302)

        member_client = self.app.test_client()
        self.login_as(member_client, "member-user", "member-password")
        response = member_client.post(
            "/search",
            data={
                "csrf_token": self.csrf_for(member_client),
                "query": "security",
            },
        )
        self.assertEqual(response.status_code, 200)

        viewer_client = self.app.test_client()
        self.login_as(viewer_client, "viewer-user", "viewer-password")
        self.assertEqual(viewer_client.get("/dashboard").status_code, 200)
        self.assertEqual(viewer_client.get("/findings").status_code, 200)
        self.assertIn(b"Read only", viewer_client.get("/findings").data)
        viewer_update = viewer_client.post(
            f"/findings/{finding_id}/status",
            data={
                "csrf_token": self.csrf_for(viewer_client),
                "status": "acknowledged",
            },
        )
        self.assertEqual(viewer_update.status_code, 403)
        self.assertNotIn(b'id="query"', viewer_client.get("/search").data)
        self.assertNotIn(b'id="sample_id"', viewer_client.get("/test-lab").data)
        response = viewer_client.post(
            "/search",
            data={
                "csrf_token": self.csrf_for(viewer_client),
                "query": "security",
            },
        )
        self.assertEqual(response.status_code, 403)

    def test_dashboard_uses_actual_sqlite_monitoring_statistics(self):
        self.login()
        with self.client.session_transaction() as session:
            organization_id = session["active_organization_id"]
            user_id = session["user_id"]
        with self.app.app_context():
            set_membership_audience(
                get_db(), user_id, organization_id, "developer"
            )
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
        self.assertIn(b'id="risk-total">4', response.data)
        self.assertIn(b'id="risk-donut-high"', response.data)
        self.assertIn(b"historical time buckets", response.data)
        self.assertIn(b"Security Search", response.data)
        self.assertIn(b"Test Lab", response.data)
        self.assertIn(b"sql injection attempt", response.data.lower())

    def test_monitoring_endpoint_refreshes_from_database_without_logging_poll(self):
        self.login()
        self.seed_event("first_event", "low", "allowed", "First row.")
        first_response = self.client.get("/api/dashboard-data")
        self.assertEqual(first_response.status_code, 200)
        first_snapshot = first_response.get_json()
        with self.client.session_transaction() as session:
            organization_id = session["active_organization_id"]
        self.assertEqual(
            first_snapshot["totals"]["total"],
            self.events_for_organization(organization_id),
        )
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
        self.assertEqual(
            self.events_for_organization(organization_id), initial_count + 1
        )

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
            self.assertIn(b"risk-donut-${level}", script.data)
            self.assertIn(b"stroke-dasharray", script.data)
            self.assertIn(b"risk-chart-description", script.data)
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
        self.assertIn(b"does not authorize, reject, or block requests", response.data)
        self.assertIn(b"small synthetic dataset", response.data)
        self.assertEqual(response.data.count(b"class=\"model-prediction\""), 3)
        self.assertEqual(response.data.count(b"class=\"comparison-probabilities\""), 3)


if __name__ == "__main__":
    unittest.main()
