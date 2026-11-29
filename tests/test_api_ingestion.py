import hashlib
import json
import os
import re
import sqlite3
import tempfile
import unittest
from contextlib import closing

from app import create_app
from database import DEMO_USERS, get_db, init_db
from repositories import add_organization_member
from werkzeug.security import generate_password_hash


class APIIngestionTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = os.path.join(self.temp_dir.name, "api.sqlite3")
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "api-ingestion-test",
                "DATABASE": self.database_path,
                "RATE_LIMIT": 500,
                "INGEST_RATE_LIMIT": 20,
                "INGEST_RATE_WINDOW": 60,
                "ML_MODEL_PATH": os.path.join(self.temp_dir.name, "missing.joblib"),
            }
        )
        self.client = self.app.test_client()
        with self.app.app_context():
            init_db()
        self.login(self.client, "demo", DEMO_USERS[0][1])
        with self.client.session_transaction() as browser_session:
            self.organization_id = browser_session["active_organization_id"]

    def tearDown(self):
        self.temp_dir.cleanup()

    @staticmethod
    def csrf(client):
        client.get("/login")
        with client.session_transaction() as browser_session:
            return browser_session["csrf_token"]

    def login(self, client, username, password):
        self.csrf(client)
        with client.session_transaction() as browser_session:
            csrf_token = browser_session["csrf_token"]
        response = client.post(
            "/login",
            data={
                "csrf_token": csrf_token,
                "username": username,
                "password": password,
            },
        )
        self.assertEqual(response.status_code, 302)

    def create_credential(self, client=None, organization_id=None, name="customer app"):
        client = client or self.client
        if organization_id is None:
            with client.session_transaction() as browser_session:
                organization_id = browser_session["active_organization_id"]
        response = client.post(
            f"/organizations/{organization_id}/api-credentials",
            data={
                "csrf_token": self.csrf(client),
                "name": name,
                "expires_in_days": "90",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"COPY NOW", response.data)
        match = re.search(rb"<code>([^<]+)</code>", response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode("ascii")

    @staticmethod
    def event(**overrides):
        payload = {
            "event_type": "request_anomaly",
            "risk_level": "medium",
            "action_taken": "rejected",
            "metadata": {
                "method": "POST",
                "route": "checkout",
                "status": 403,
                "parameter_count": 1,
            },
        }
        payload.update(overrides)
        return payload

    def ingest(self, token, payload=None, key="request-001", client=None):
        client = client or self.app.test_client()
        return client.post(
            "/api/v1/ingest/events",
            json=self.event() if payload is None else payload,
            headers={
                "Authorization": f"Bearer {token}",
                "Idempotency-Key": key,
            },
        )

    def test_owner_created_token_is_displayed_once_and_only_hash_is_stored(self):
        token = self.create_credential()
        prefix, secret = token.removeprefix("cs_live_").split(".", 1)
        with closing(sqlite3.connect(self.database_path)) as db, db:
            db.row_factory = sqlite3.Row
            credential = db.execute(
                "SELECT * FROM api_credentials WHERE token_prefix = ?", (prefix,)
            ).fetchone()
        self.assertEqual(
            credential["token_hash"],
            hashlib.sha256(secret.encode("ascii")).hexdigest(),
        )
        self.assertNotIn(token, json.dumps(dict(credential)))
        self.assertNotIn(secret, json.dumps(dict(credential)))
        self.assertIsNotNone(credential["created_at"])
        self.assertIsNotNone(credential["expires_at"])
        organizations_page = self.client.get("/organizations")
        self.assertIn(b"Connected applications", organizations_page.data)
        self.assertNotIn(token.encode(), organizations_page.data)
        self.assertNotIn(credential["token_hash"].encode(), organizations_page.data)
        self.assertEqual(self.ingest(token, key="no-token-log-0001").status_code, 201)
        with closing(sqlite3.connect(self.database_path)) as db, db:
            event_rows = db.execute(
                "SELECT request_summary, provenance, detection_reason FROM security_events"
            ).fetchall()
        self.assertFalse(any(token in repr(tuple(row)) for row in event_rows))

    def test_invalid_missing_and_expired_credentials_return_json_401(self):
        token = self.create_credential()
        anonymous = self.app.test_client()
        missing = anonymous.post(
            "/api/v1/ingest/events",
            json=self.event(),
            headers={"Idempotency-Key": "missing-01"},
        )
        self.assertEqual(missing.status_code, 401)
        self.assertEqual(missing.json["error"]["code"], "invalid_token")
        self.assertEqual(missing.headers["WWW-Authenticate"], "Bearer")

        invalid = self.ingest("cs_live_000000000000." + "a" * 43)
        self.assertEqual(invalid.status_code, 401)
        self.assertEqual(invalid.json["error"]["code"], "invalid_token")

        prefix = token.removeprefix("cs_live_").split(".", 1)[0]
        with self.app.app_context():
            get_db().execute(
                "UPDATE api_credentials SET expires_at = ? WHERE token_prefix = ?",
                ("2000-01-01T00:00:00+00:00", prefix),
            )
            get_db().commit()
        expired = self.ingest(token)
        self.assertEqual(expired.status_code, 401)
        self.assertEqual(expired.json["error"]["code"], "invalid_token")

    def test_malformed_stored_scope_is_rejected_without_server_error(self):
        token = self.create_credential()
        prefix = token.removeprefix("cs_live_").split(".", 1)[0]
        with self.app.app_context():
            get_db().execute(
                "UPDATE api_credentials SET scopes = ? WHERE token_prefix = ?",
                ("[{}]", prefix),
            )
            get_db().commit()
        response = self.ingest(token, key="invalid-scope-0001")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json["error"]["code"], "invalid_token")

    def test_revocation_disables_token_and_is_workspace_scoped(self):
        token = self.create_credential()
        prefix = token.removeprefix("cs_live_").split(".", 1)[0]
        with self.app.app_context():
            public_id = get_db().execute(
                "SELECT public_id FROM api_credentials WHERE token_prefix = ?",
                (prefix,),
            ).fetchone()["public_id"]
        response = self.client.post(
            f"/organizations/{self.organization_id}/api-credentials/{public_id}/revoke",
            data={"csrf_token": self.csrf(self.client)},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.ingest(token).status_code, 401)
        with closing(sqlite3.connect(self.database_path)) as db, db:
            revoked_at = db.execute(
                "SELECT revoked_at FROM api_credentials WHERE public_id = ?",
                (public_id,),
            ).fetchone()[0]
        self.assertIsNotNone(revoked_at)

    def test_members_cannot_create_credentials(self):
        with self.app.app_context():
            db = get_db()
            db.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                ("ordinary-member", generate_password_hash("member-password")),
            )
            db.commit()
            self.assertTrue(
                add_organization_member(
                    db, self.organization_id, "ordinary-member", "member"
                )
            )
        member_client = self.app.test_client()
        self.login(member_client, "ordinary-member", "member-password")
        response = member_client.post(
            f"/organizations/{self.organization_id}/api-credentials",
            data={
                "csrf_token": self.csrf(member_client),
                "name": "unauthorized",
                "expires_in_days": "90",
            },
        )
        self.assertEqual(response.status_code, 403)
        with closing(sqlite3.connect(self.database_path)) as db, db:
            count = db.execute(
                "SELECT COUNT(*) FROM api_credentials WHERE name = 'unauthorized'"
            ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_workspace_admin_can_create_a_scoped_credential(self):
        admin_client = self.app.test_client()
        self.login(admin_client, "analyst", DEMO_USERS[1][1])
        token = self.create_credential(client=admin_client, name="admin integration")
        response = self.ingest(token, key="admin-event-0001")
        self.assertEqual(response.status_code, 201)
        with closing(sqlite3.connect(self.database_path)) as db, db:
            row = db.execute(
                "SELECT organization_id, created_by_user_id "
                "FROM api_credentials WHERE name = 'admin integration'"
            ).fetchone()
        self.assertEqual(row, (self.organization_id, 2))

    def test_ingestion_uses_credential_workspace_and_rejects_claimed_workspace(self):
        first_token = self.create_credential(name="first workspace")
        create_workspace = self.client.post(
            "/organizations",
            data={
                "csrf_token": self.csrf(self.client),
                "name": "Separate Workspace",
                "audience": "developer",
            },
        )
        self.assertEqual(create_workspace.status_code, 302)
        with self.client.session_transaction() as browser_session:
            second_workspace_id = browser_session["active_organization_id"]
        second_token = self.create_credential(name="second workspace")

        first_event = self.ingest(first_token, key="first-workspace-01")
        second_event = self.ingest(second_token, key="second-workspace-01")
        self.assertEqual(first_event.status_code, 201)
        self.assertEqual(second_event.status_code, 201)
        with closing(sqlite3.connect(self.database_path)) as db, db:
            first_org = db.execute(
                "SELECT organization_id FROM security_events WHERE id = ?",
                (first_event.json["data"]["event_id"],),
            ).fetchone()[0]
            second_org = db.execute(
                "SELECT organization_id FROM security_events WHERE id = ?",
                (second_event.json["data"]["event_id"],),
            ).fetchone()[0]
        self.assertEqual(first_org, self.organization_id)
        self.assertEqual(second_org, second_workspace_id)

        forged = self.event(organization_id=second_workspace_id)
        response = self.ingest(first_token, forged, key="forged-workspace-01")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json["error"]["code"], "invalid_event")

    def test_payload_validation_blocks_sensitive_fields_and_never_stores_them(self):
        token = self.create_credential()
        marker = "sensitive-body-marker"
        invalid_payloads = (
            self.event(password=marker),
            self.event(
                metadata={
                    "method": "POST",
                    "password": marker,
                }
            ),
            self.event(metadata={"route": "https://example.test/private"}),
            self.event(risk_level="critical"),
        )
        for index, payload in enumerate(invalid_payloads):
            with self.subTest(payload=payload):
                response = self.ingest(
                    token, payload, key=f"invalid-event-{index:04}"
                )
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.json["error"]["code"], "invalid_event")
        with closing(sqlite3.connect(self.database_path)) as db, db:
            rows = db.execute(
                "SELECT request_summary, provenance, detection_reason "
                "FROM security_events"
            ).fetchall()
        self.assertFalse(any(marker in repr(tuple(row)) for row in rows))

    def test_ingestion_rejects_non_json_malformed_json_and_wrong_methods_as_json(self):
        token = self.create_credential()
        client = self.app.test_client()
        headers = {
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": "malformed-0001",
        }
        unsupported = client.post(
            "/api/v1/ingest/events",
            data="{}",
            headers={**headers, "Content-Type": "text/plain"},
        )
        self.assertEqual(unsupported.status_code, 415)
        self.assertEqual(unsupported.json["error"]["code"], "unsupported_media_type")

        malformed = client.post(
            "/api/v1/ingest/events",
            data="{",
            headers={**headers, "Content-Type": "application/json"},
        )
        self.assertEqual(malformed.status_code, 400)
        self.assertEqual(malformed.json["error"]["code"], "invalid_json")

        wrong_method = client.get("/api/v1/ingest/events")
        self.assertEqual(wrong_method.status_code, 405)
        self.assertEqual(wrong_method.json["error"]["code"], "method_not_allowed")

    def test_oversized_payloads_return_consistent_json_413(self):
        token = self.create_credential()
        headers = {
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": "oversized-001",
            "Content-Type": "application/json",
        }
        response = self.app.test_client().post(
            "/api/v1/ingest/events",
            data=json.dumps({"padding": "x" * 9000}),
            headers=headers,
        )
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.json["error"]["code"], "payload_too_large")
        global_limit = self.app.test_client().post(
            "/api/v1/ingest/events",
            data=json.dumps({"padding": "x" * 20000}),
            headers={**headers, "Idempotency-Key": "oversized-002"},
        )
        self.assertEqual(global_limit.status_code, 413)
        self.assertEqual(
            global_limit.json["error"]["code"],
            "payload_too_large",
        )

    def test_duplicate_submissions_are_idempotent_and_conflicts_return_409(self):
        token = self.create_credential()
        first = self.ingest(token, key="idempotent-001")
        duplicate = self.ingest(token, key="idempotent-001")
        conflict = self.ingest(
            token,
            self.event(risk_level="high"),
            key="idempotent-001",
        )
        self.assertEqual(first.status_code, 201)
        self.assertEqual(duplicate.status_code, 200)
        self.assertTrue(duplicate.json["data"]["duplicate"])
        self.assertEqual(
            first.json["data"]["event_id"],
            duplicate.json["data"]["event_id"],
        )
        self.assertEqual(conflict.status_code, 409)
        self.assertEqual(conflict.json["error"]["code"], "idempotency_conflict")
        with closing(sqlite3.connect(self.database_path)) as db, db:
            count = db.execute(
                "SELECT COUNT(*) FROM security_events WHERE source = 'external_integration'"
            ).fetchone()[0]
        self.assertEqual(count, 1)

    def test_external_detection_creates_workspace_finding(self):
        token = self.create_credential()
        response = self.ingest(
            token,
            self.event(
                event_type="sql_injection_attempt",
                risk_level="high",
                action_taken="blocked",
            ),
            key="external-finding-01",
        )
        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.json["data"]["finding_linked"])
        with closing(sqlite3.connect(self.database_path)) as db, db:
            result = db.execute(
                "SELECT f.organization_id, e.organization_id, e.source "
                "FROM findings AS f JOIN finding_evidence AS fe ON fe.finding_id = f.id "
                "JOIN security_events AS e ON e.id = fe.event_id"
            ).fetchone()
        self.assertEqual(result, (self.organization_id, self.organization_id, "external_integration"))

    def test_per_credential_rate_limit_returns_json_429(self):
        token = self.create_credential()
        limited_app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "limited-ingest-test",
                "DATABASE": self.database_path,
                "RATE_LIMIT": 500,
                "INGEST_RATE_LIMIT": 1,
                "INGEST_RATE_WINDOW": 60,
                "ML_MODEL_PATH": os.path.join(self.temp_dir.name, "missing.joblib"),
            }
        )
        client = limited_app.test_client()
        first = self.ingest(token, key="rate-limit-0001", client=client)
        second = self.ingest(token, key="rate-limit-0002", client=client)
        self.assertEqual(first.status_code, 201)
        self.assertEqual(second.status_code, 429)
        self.assertEqual(second.json["error"]["code"], "rate_limited")
        self.assertEqual(second.headers["Retry-After"], "60")


if __name__ == "__main__":
    unittest.main()
