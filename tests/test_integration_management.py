import hashlib
import json
import os
import re
import tempfile
import unittest

from app import create_app
from database import DEMO_USERS, get_db, init_db
from repositories import add_organization_member
from werkzeug.security import generate_password_hash


class IntegrationManagementTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = os.path.join(self.temp_dir.name, "integrations.sqlite3")
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "integration-management-test",
                "DATABASE": self.database_path,
                "RATE_LIMIT": 500,
                "INGEST_RATE_LIMIT": 50,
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
        response = client.post(
            "/login",
            data={
                "csrf_token": self.csrf(client),
                "username": username,
                "password": password,
            },
        )
        self.assertEqual(response.status_code, 302)

    def create_integration(
        self,
        client=None,
        organization_id=None,
        name="customer app",
        integration_type="python_sdk",
    ):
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
                "integration_type": integration_type,
            },
        )
        self.assertEqual(response.status_code, 200)
        match = re.search(rb"<code>([^<]+)</code>", response.data)
        self.assertIsNotNone(match)
        token = match.group(1).decode("ascii")
        token_prefix = token.removeprefix("cs_live_").split(".", 1)[0]
        with self.app.app_context():
            integration = get_db().execute(
                """
                SELECT i.public_id
                FROM integrations AS i
                JOIN api_credentials AS c ON c.id = i.credential_id
                WHERE c.token_prefix = ?
                """,
                (token_prefix,),
            ).fetchone()
        return token, integration["public_id"]

    def set_audience(self, client, audience, organization_id=None):
        organization_id = organization_id or self.organization_id
        return client.post(
            f"/organizations/{organization_id}/audience",
            data={
                "csrf_token": self.csrf(client),
                "audience": audience,
            },
        )

    @staticmethod
    def make_event(event_type="integration_test"):
        return {
            "event_type": event_type,
            "risk_level": "low",
            "action_taken": "allowed",
            "metadata": {
                "method": "POST",
                "route": "integration_check",
                "status": 200,
                "parameter_count": 0,
            },
        }

    def ingest(self, token, event_type, key):
        return self.app.test_client().post(
            "/api/v1/ingest/events",
            json=self.make_event(event_type),
            headers={
                "Authorization": f"Bearer {token}",
                "Idempotency-Key": key,
            },
        )

    def add_role_user(self, username, role):
        with self.app.app_context():
            db = get_db()
            db.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, generate_password_hash("role-test-password")),
            )
            db.commit()
            self.assertTrue(
                add_organization_member(
                    db, self.organization_id, username, role
                )
            )

    def test_all_roles_can_view_scoped_integration_with_audience_specific_setup(self):
        _token, integration_id = self.create_integration()
        detail_url = (
            f"/organizations/{self.organization_id}/integrations/{integration_id}"
        )

        small_business = self.client.get(detail_url)
        self.assertEqual(small_business.status_code, 200)
        self.assertIn(b"APPLICATION CONNECTION", small_business.data)
        self.assertNotIn(b"Python SDK example", small_business.data)
        self.set_audience(self.client, "developer")
        developer = self.client.get(detail_url)
        self.assertIn(b"Python SDK example", developer.data)
        self.assertIn(b"integration_test", developer.data)

        self.add_role_user("member-ui", "member")
        self.add_role_user("viewer-ui", "viewer")
        for username, audience in (
            ("analyst", "small_business"),
            ("member-ui", "developer"),
            ("viewer-ui", "small_business"),
        ):
            with self.subTest(role_user=username):
                client = self.app.test_client()
                password = (
                    DEMO_USERS[1][1]
                    if username == "analyst"
                    else "role-test-password"
                )
                self.login(client, username, password)
                self.set_audience(client, audience)
                response = client.get(detail_url)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(
                    b"Python SDK example" in response.data,
                    audience == "developer",
                )
                if username in {"member-ui", "viewer-ui"}:
                    self.assertEqual(
                        client.post(
                            f"/organizations/{self.organization_id}/api-credentials",
                            data={
                                "csrf_token": self.csrf(client),
                                "name": "unauthorized",
                                "expires_in_days": "90",
                            },
                        ).status_code,
                        403,
                    )
                    revoke = client.post(
                        f"{detail_url}/revoke",
                        data={"csrf_token": self.csrf(client)},
                    )
                    self.assertEqual(revoke.status_code, 403)

    def test_owner_and_admin_can_create_revoke_and_inspect_status(self):
        owner_token, owner_integration = self.create_integration(name="owner app")
        admin = self.app.test_client()
        self.login(admin, "analyst", DEMO_USERS[1][1])
        admin_token, admin_integration = self.create_integration(
            admin, name="admin app"
        )
        self.assertEqual(
            self.client.get(
                f"/organizations/{self.organization_id}/integrations/{owner_integration}"
            ).status_code,
            200,
        )

        revoke = admin.post(
            f"/organizations/{self.organization_id}/integrations/{admin_integration}/revoke",
            data={"csrf_token": self.csrf(admin)},
        )
        self.assertEqual(revoke.status_code, 302)
        self.assertEqual(
            self.ingest(admin_token, "normal_event", "revoked-key-001").status_code,
            401,
        )
        revoked_page = self.client.get(
            f"/organizations/{self.organization_id}/integrations/{admin_integration}"
        )
        self.assertIn(b"Disconnected", revoked_page.data)
        owner_revoke = self.client.post(
            f"/organizations/{self.organization_id}/integrations/{owner_integration}/revoke",
            data={"csrf_token": self.csrf(self.client)},
        )
        self.assertEqual(owner_revoke.status_code, 302)
        self.assertEqual(
            self.ingest(owner_token, "normal_event", "active-key-001").status_code,
            401,
        )

    def test_supported_framework_types_are_saved_and_setup_guides_match(self):
        self.set_audience(self.client, "developer")
        for integration_type, label in (
            ("python_sdk", b"Python SDK"),
            ("fastapi", b"FastAPI"),
            ("node_express", b"Node.js / Express"),
            ("nextjs", b"Next.js (server-side)"),
        ):
            with self.subTest(integration_type=integration_type):
                _token, public_id = self.create_integration(
                    name=f"{integration_type} app",
                    integration_type=integration_type,
                )
                page = self.client.get(
                    f"/organizations/{self.organization_id}/integrations/{public_id}"
                )
                self.assertEqual(page.status_code, 200)
                self.assertIn(label, page.data)

        rejected = self.client.post(
            f"/organizations/{self.organization_id}/api-credentials",
            data={
                "csrf_token": self.csrf(self.client),
                "name": "unknown integration",
                "expires_in_days": "90",
                "integration_type": "unsupported",
            },
        )
        self.assertEqual(rejected.status_code, 400)

    def test_test_event_updates_connection_history_but_never_creates_a_finding(self):
        token, integration_id = self.create_integration()
        response = self.ingest(token, "integration_test", "test-event-key-01")
        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.json["data"]["test_event"])
        self.assertFalse(response.json["data"]["finding_linked"])

        page = self.client.get(
            f"/organizations/{self.organization_id}/integrations/{integration_id}"
        )
        self.assertIn(b"Connection verified", page.data)
        self.assertIn(b"TEST EVENT", page.data)
        self.assertNotIn(token.encode("ascii"), page.data)
        with self.app.app_context():
            db = get_db()
            integration = db.execute(
                """
                SELECT i.name, i.integration_type, i.created_at,
                       c.token_hash, c.revoked_at, c.expires_at
                FROM integrations AS i
                JOIN api_credentials AS c ON c.id = i.credential_id
                WHERE i.public_id = ?
                """,
                (integration_id,),
            ).fetchone()
            findings = db.execute(
                """
                SELECT COUNT(*) FROM findings
                WHERE organization_id = ? AND event_type = 'integration_test'
                """,
                (self.organization_id,),
            ).fetchone()[0]
            event = db.execute(
                "SELECT provenance, detection_reason FROM security_events WHERE id = ?",
                (response.json["data"]["event_id"],),
            ).fetchone()
        self.assertEqual(findings, 0)
        self.assertTrue(json.loads(event["provenance"])["test_event"])
        self.assertIn("does not represent a security finding", event["detection_reason"])
        self.assertEqual(integration["integration_type"], "python_sdk")
        self.assertIsNotNone(integration["created_at"])
        self.assertIsNotNone(integration["token_hash"])
        self.assertIsNone(integration["revoked_at"])
        self.assertIn("Connected", page.data.decode())

    def test_history_is_limited_to_its_integration_and_workspace(self):
        alpha_token, alpha_id = self.create_integration(name="alpha app")
        beta_token, beta_id = self.create_integration(name="beta app")
        self.set_audience(self.client, "developer")
        self.assertEqual(self.ingest(alpha_token, "alpha_signal", "alpha-key-001").status_code, 201)
        self.assertEqual(self.ingest(beta_token, "beta_signal", "beta-key-0001").status_code, 201)

        alpha_page = self.client.get(
            f"/organizations/{self.organization_id}/integrations/{alpha_id}"
        )
        beta_page = self.client.get(
            f"/organizations/{self.organization_id}/integrations/{beta_id}"
        )
        self.assertIn(b"Alpha Signal", alpha_page.data)
        self.assertNotIn(b"Beta Signal", alpha_page.data)
        self.assertIn(b"Beta Signal", beta_page.data)
        self.assertNotIn(b"Alpha Signal", beta_page.data)

        create_workspace = self.client.post(
            "/organizations",
            data={
                "csrf_token": self.csrf(self.client),
                "name": "Private Workspace",
                "audience": "developer",
            },
        )
        self.assertEqual(create_workspace.status_code, 302)
        with self.client.session_transaction() as browser_session:
            other_organization_id = browser_session["active_organization_id"]
        _other_token, other_integration = self.create_integration(
            organization_id=other_organization_id, name="private app"
        )
        outsider = self.app.test_client()
        self.login(outsider, "analyst", DEMO_USERS[1][1])
        forbidden = outsider.get(
            f"/organizations/{other_organization_id}/integrations/{other_integration}"
        )
        self.assertEqual(forbidden.status_code, 404)

    def test_expired_connection_status_and_test_event_provenance(self):
        token, integration_id = self.create_integration()
        prefix = token.removeprefix("cs_live_").split(".", 1)[0]
        with self.app.app_context():
            get_db().execute(
                "UPDATE api_credentials SET expires_at = ? WHERE token_prefix = ?",
                ("2000-01-01T00:00:00+00:00", prefix),
            )
            get_db().commit()
        page = self.client.get(
            f"/organizations/{self.organization_id}/integrations/{integration_id}"
        )
        self.assertIn(b"Needs reconnecting", page.data)
        rejected = self.ingest(token, "normal_event", "expired-key-001")
        self.assertEqual(rejected.status_code, 401)

    def test_migration_backfills_existing_credentials_without_exposing_hashes(self):
        with self.app.app_context():
            db = get_db()
            organization_id = self.organization_id
            db.execute(
                """
                INSERT INTO api_credentials
                    (public_id, organization_id, created_by_user_id, name,
                     token_prefix, token_hash, scopes, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "legacy-credential-public-id",
                    organization_id,
                    1,
                    "legacy integration",
                    "legacytoken123",
                    hashlib.sha256(b"legacy-secret").hexdigest(),
                    json.dumps(["events:write"]),
                    "2025-01-01T00:00:00+00:00",
                    "2030-01-01T00:00:00+00:00",
                ),
            )
            db.execute("DROP TABLE integrations")
            db.execute("DELETE FROM schema_migrations WHERE version >= 5")
            db.commit()
            init_db()
            integration = db.execute(
                """
                SELECT i.organization_id, i.integration_type, i.name, i.created_at,
                       c.token_hash
                FROM integrations AS i
                JOIN api_credentials AS c ON c.id = i.credential_id
                WHERE c.public_id = ?
                """,
                ("legacy-credential-public-id",),
            ).fetchone()
        self.assertEqual(integration["organization_id"], self.organization_id)
        self.assertEqual(integration["integration_type"], "python_sdk")
        self.assertEqual(integration["name"], "legacy integration")
        self.assertEqual(integration["created_at"], "2025-01-01T00:00:00+00:00")
        self.assertEqual(
            integration["token_hash"], hashlib.sha256(b"legacy-secret").hexdigest()
        )


if __name__ == "__main__":
    unittest.main()
