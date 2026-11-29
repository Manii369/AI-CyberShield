import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from email import policy
from email.parser import BytesParser
from pathlib import Path
from unittest.mock import patch

from app import create_app
from database import DEMO_USERS, get_db, init_db
from repositories import add_organization_member
from security.identity import hash_token
from werkzeug.security import check_password_hash


STRONG_PASSWORD = "Strong-Password-42!"


class IdentityManagementTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = os.path.join(self.temp_dir.name, "identity.sqlite3")
        self.outbox = os.path.join(self.temp_dir.name, "mail")
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "identity-test-secret",
                "DATABASE": self.database_path,
                "EMAIL_OUTBOX_DIR": self.outbox,
                "EMAIL_PROVIDER": "development_file",
                "RATE_LIMIT": 500,
                "PASSWORD_RESET_RATE_LIMIT": 20,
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
        response = client.get("/login")
        self.assertEqual(response.status_code, 200)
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

    def latest_email(self):
        files = list(Path(self.outbox).glob("*.eml"))
        self.assertTrue(files)
        message = BytesParser(policy=policy.default).parsebytes(
            max(files, key=lambda path: path.stat().st_mtime_ns).read_bytes()
        )
        return message, message.get_content()

    @staticmethod
    def csrf_post(client, path, data):
        return client.post(path, data={"csrf_token": IdentityManagementTests.csrf(client), **data})

    def invite(self, email="new.member@example.test", role="viewer", client=None):
        client = client or self.client
        response = self.csrf_post(
            client,
            f"/organizations/{self.organization_id}/invitations",
            {"email": email, "role": role},
        )
        self.assertEqual(response.status_code, 302)
        message, body = self.latest_email()
        self.assertEqual(message["To"], email)
        token = body.split("#", 1)[1].strip()
        return token

    def test_owner_provisioning_is_one_time_and_does_not_seed_production_accounts(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            database_path = os.path.join(temp_dir, "production.sqlite3")
            production_config = {
                "TESTING": True,
                "ENVIRONMENT": "production",
                "DEMO_MODE": False,
                "SECRET_KEY_CONFIGURED": True,
                "SECRET_KEY": "p" * 32,
                "DEBUG": False,
                "SESSION_COOKIE_SECURE": True,
                "TRUSTED_HOSTS": ["shield.example.test"],
                "RATE_LIMIT_BACKEND": "redis",
                "REDIS_URL": "rediss://user:pass@redis.example.test:6379/0",
                "REDIS_KEY_PREFIX": "production-test",
                "REDIS_SOCKET_TIMEOUT": 0.1,
                "TRUSTED_PROXY_HOPS": 0,
                "EMAIL_PROVIDER": "smtp",
                "EMAIL_FROM": "noreply@example.test",
                "SMTP_HOST": "mail.example.test",
                "SMTP_PORT": 587,
                "SMTP_USE_TLS": True,
                "PUBLIC_BASE_URL": "https://shield.example.test",
                "DATABASE": database_path,
                "EMAIL_OUTBOX_DIR": os.path.join(temp_dir, "mail"),
                "ML_MODEL_PATH": os.path.join(temp_dir, "missing.joblib"),
            }
            with patch(
                "app.create_rate_limit_backends",
                return_value=(None, None, None, None),
            ):
                app = create_app(production_config)
            with app.app_context():
                init_db()
                self.assertEqual(
                    get_db().execute("SELECT COUNT(*) FROM users").fetchone()[0], 0
                )
                self.assertEqual(
                    get_db().execute(
                        "SELECT value FROM system_state "
                        "WHERE key = 'initial_owner_provisioned'"
                    ).fetchone()["value"],
                    "0",
                )
            runner = app.test_cli_runner()
            result = runner.invoke(
                args=["provision-owner"],
                input=(
                    "first.owner\nowner@example.test\n"
                    f"{STRONG_PASSWORD}\n{STRONG_PASSWORD}\n"
                ),
            )
            self.assertEqual(result.exit_code, 0, result.output)
            self.assertNotIn(STRONG_PASSWORD, result.output)
            second = runner.invoke(
                args=["provision-owner"],
                input=(
                    "second.owner\nsecond@example.test\n"
                    f"{STRONG_PASSWORD}\n{STRONG_PASSWORD}\n"
                ),
            )
            self.assertNotEqual(second.exit_code, 0)
            with closing(sqlite3.connect(database_path)) as db, db:
                self.assertEqual(
                    db.execute("SELECT COUNT(*) FROM users").fetchone()[0], 1
                )
                self.assertEqual(
                    db.execute(
                        "SELECT role FROM memberships JOIN users "
                        "ON users.id = memberships.user_id "
                        "WHERE users.username = 'first.owner'"
                    ).fetchone()[0],
                    "owner",
                )

    def test_account_registration_is_invitation_only(self):
        response = self.client.get("/register")
        self.assertEqual(response.status_code, 404)

    def test_operator_email_assignment_enables_recovery_and_invalidates_sessions(self):
        result = self.app.test_cli_runner().invoke(
            args=["set-account-email", "demo"],
            input="demo.recovery@example.test\n",
        )
        self.assertEqual(result.exit_code, 0, result.output)
        with self.app.app_context():
            account = get_db().execute(
                "SELECT email, session_version FROM users WHERE username = 'demo'"
            ).fetchone()
            self.assertEqual(account["email"], "demo.recovery@example.test")
            self.assertEqual(account["session_version"], 1)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_production_upgrade_disables_only_unchanged_seed_credentials(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            database_path = os.path.join(temp_dir, "upgrade.sqlite3")
            demo_app = create_app(
                {
                    "TESTING": True,
                    "DEMO_MODE": True,
                    "SECRET_KEY": "demo-upgrade-secret",
                    "DATABASE": database_path,
                    "ML_MODEL_PATH": os.path.join(temp_dir, "missing.joblib"),
                }
            )
            with demo_app.app_context():
                init_db()

            production_app = create_app(
                {
                    "TESTING": True,
                    "DEMO_MODE": False,
                    "SECRET_KEY": "production-upgrade-secret",
                    "DATABASE": database_path,
                    "ML_MODEL_PATH": os.path.join(temp_dir, "missing.joblib"),
                }
            )
            client = production_app.test_client()
            with production_app.app_context():
                init_db()
                rows = get_db().execute(
                    "SELECT username, disabled_at FROM users ORDER BY username"
                ).fetchall()
                self.assertEqual(len(rows), len(DEMO_USERS))
                self.assertTrue(all(row["disabled_at"] for row in rows))
                self.assertEqual(
                    get_db().execute("SELECT COUNT(*) FROM memberships").fetchone()[0],
                    len(DEMO_USERS),
                )
            response = self.csrf_post(
                client,
                "/login",
                {"username": "demo", "password": DEMO_USERS[0][1]},
            )
            self.assertEqual(response.status_code, 401)

            result = production_app.test_cli_runner().invoke(
                args=["provision-owner"],
                input=(
                    "first.owner\nowner@example.test\n"
                    f"{STRONG_PASSWORD}\n{STRONG_PASSWORD}\n"
                ),
            )
            self.assertEqual(result.exit_code, 0, result.output)
            with closing(sqlite3.connect(database_path)) as db, db:
                self.assertEqual(
                    db.execute("SELECT COUNT(*) FROM users").fetchone()[0], 3
                )
                self.assertEqual(
                    db.execute("SELECT COUNT(*) FROM memberships").fetchone()[0],
                    len(DEMO_USERS) + 1,
                )

    def test_invitation_is_hashed_single_use_and_assigns_only_allowed_role(self):
        token = self.invite()
        with self.app.app_context():
            invitation = get_db().execute(
                "SELECT token_hash, email, role, status FROM invitations"
            ).fetchone()
            self.assertEqual(invitation["token_hash"], hash_token(token))
            self.assertNotIn(token, invitation["token_hash"])
            self.assertEqual(invitation["role"], "viewer")
            self.assertEqual(invitation["status"], "pending")

        accept_client = self.app.test_client()
        accepted = self.csrf_post(
            accept_client,
            "/accept-invitation",
            {
                "token": token,
                "username": "new.viewer",
                "password": STRONG_PASSWORD,
                "password_confirmation": STRONG_PASSWORD,
            },
        )
        self.assertEqual(accepted.status_code, 302)
        with accept_client.session_transaction() as browser_session:
            self.assertEqual(browser_session["username"], "new.viewer")
            accepted_user_id = browser_session["user_id"]
        with self.app.app_context():
            membership = get_db().execute(
                "SELECT role FROM memberships WHERE user_id = ?",
                (accepted_user_id,),
            ).fetchone()
            invitation = get_db().execute(
                "SELECT status, accepted_at FROM invitations"
            ).fetchone()
            self.assertEqual(membership["role"], "viewer")
            self.assertEqual(invitation["status"], "accepted")
            self.assertIsNotNone(invitation["accepted_at"])

        reused = self.csrf_post(
            accept_client,
            "/accept-invitation",
            {
                "token": token,
                "username": "another.viewer",
                "password": STRONG_PASSWORD,
                "password_confirmation": STRONG_PASSWORD,
            },
        )
        self.assertEqual(reused.status_code, 400)

    def test_invitation_expiry_role_authorization_and_csrf(self):
        token = self.invite(email="expired@example.test")
        with self.app.app_context():
            get_db().execute(
                "UPDATE invitations SET expires_at = '2000-01-01T00:00:00+00:00'"
            )
            get_db().commit()
        expired = self.csrf_post(
            self.app.test_client(),
            "/accept-invitation",
            {
                "token": token,
                "username": "expired.user",
                "password": STRONG_PASSWORD,
                "password_confirmation": STRONG_PASSWORD,
            },
        )
        self.assertEqual(expired.status_code, 400)
        with self.app.app_context():
            self.assertEqual(
                get_db().execute("SELECT status FROM invitations").fetchone()["status"],
                "expired",
            )
        self.invite(email="expired@example.test")
        with self.app.app_context():
            statuses = get_db().execute(
                "SELECT status FROM invitations ORDER BY id"
            ).fetchall()
            self.assertEqual([row["status"] for row in statuses], ["expired", "pending"])

        admin = self.app.test_client()
        self.login(admin, "analyst", DEMO_USERS[1][1])
        denied_role = self.csrf_post(
            admin,
            f"/organizations/{self.organization_id}/invitations",
            {"email": "admin@example.test", "role": "admin"},
        )
        self.assertEqual(denied_role.status_code, 403)
        denied_without_csrf = admin.post(
            f"/organizations/{self.organization_id}/invitations",
            data={"email": "member@example.test", "role": "viewer"},
        )
        self.assertEqual(denied_without_csrf.status_code, 400)

    def test_workspace_role_changes_removal_owner_protection_and_tenant_isolation(self):
        with self.app.app_context():
            add_organization_member(
                get_db(),
                self.organization_id,
                "analyst",
                "admin",
                actor_user_id=1,
            )
        member_id = None
        with self.app.app_context():
            cursor = get_db().execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                ("member.account", "test-hash"),
            )
            member_id = cursor.lastrowid
            get_db().execute(
                "INSERT INTO memberships "
                "(organization_id, user_id, role, audience, created_at) "
                "VALUES (?, ?, 'member', 'developer', '2026-01-01T00:00:00+00:00')",
                (self.organization_id, member_id),
            )
            get_db().commit()

        role_change = self.csrf_post(
            self.client,
            f"/organizations/{self.organization_id}/members/{member_id}/role",
            {"role": "viewer"},
        )
        self.assertEqual(role_change.status_code, 302)
        with self.app.app_context():
            self.assertEqual(
                get_db().execute(
                    "SELECT role FROM memberships WHERE user_id = ?",
                    (member_id,),
                ).fetchone()["role"],
                "viewer",
            )

        with self.client.session_transaction() as browser_session:
            logged_in_owner_id = browser_session["user_id"]
        owner_remove = self.client.post(
            f"/organizations/{self.organization_id}/members/{logged_in_owner_id}/remove",
            data={"csrf_token": self.csrf(self.client)},
        )
        self.assertEqual(owner_remove.status_code, 403)

        admin = self.app.test_client()
        self.login(admin, "analyst", DEMO_USERS[1][1])
        admin_promote = self.csrf_post(
            admin,
            f"/organizations/{self.organization_id}/members/{member_id}/role",
            {"role": "admin"},
        )
        self.assertEqual(admin_promote.status_code, 403)
        removed = self.csrf_post(
            admin,
            f"/organizations/{self.organization_id}/members/{member_id}/remove",
            {},
        )
        self.assertEqual(removed.status_code, 302)

        other_workspace = self.csrf_post(
            self.client,
            "/organizations",
            {"name": "Private workspace", "audience": "developer"},
        )
        self.assertEqual(other_workspace.status_code, 302)
        with self.client.session_transaction() as browser_session:
            other_org = browser_session["active_organization_id"]
        stranger = self.app.test_client()
        self.login(stranger, "analyst", DEMO_USERS[1][1])
        denied = self.csrf_post(
            stranger,
            f"/organizations/{other_org}/invitations",
            {"email": "cross-tenant@example.test", "role": "viewer"},
        )
        self.assertEqual(denied.status_code, 404)

        with self.app.app_context():
            actions = {
                row["action"]
                for row in get_db().execute(
                    "SELECT action FROM workspace_audit_log WHERE organization_id = ?",
                    (self.organization_id,),
                )
            }
        self.assertIn("member_role_changed", actions)
        self.assertIn("member_removed", actions)

    def test_password_reset_is_generic_expiring_single_use_and_invalidates_sessions(self):
        with self.app.app_context():
            get_db().execute(
                "UPDATE users SET email = ? WHERE username = 'demo'",
                ("demo@example.test",),
            )
            get_db().commit()

        reset_client = self.app.test_client()
        generic_existing = self.csrf_post(
            reset_client, "/password-reset", {"email": "demo@example.test"}
        )
        self.assertEqual(generic_existing.status_code, 302)
        message, body = self.latest_email()
        self.assertEqual(message["To"], "demo@example.test")
        self.assertIn("#", body)
        self.assertNotIn("?", body)
        token = body.split("#", 1)[1].splitlines()[0].strip()
        with self.app.app_context():
            row = get_db().execute(
                "SELECT token_hash FROM password_reset_tokens"
            ).fetchone()
            self.assertEqual(row["token_hash"], hash_token(token))
            self.assertNotIn(token, row["token_hash"])

        generic_unknown = self.csrf_post(
            reset_client, "/password-reset", {"email": "unknown@example.test"}
        )
        self.assertEqual(generic_unknown.status_code, 302)
        with reset_client.session_transaction() as browser_session:
            csrf_token = browser_session["csrf_token"]
        complete = reset_client.post(
            "/password-reset/complete",
            data={
                "csrf_token": csrf_token,
                "token": token,
                "password": "Replacement-Password-84!",
                "password_confirmation": "Replacement-Password-84!",
            },
        )
        self.assertEqual(complete.status_code, 302)
        with self.app.app_context():
            user = get_db().execute(
                "SELECT password_hash, session_version FROM users WHERE username = 'demo'"
            ).fetchone()
            self.assertTrue(
                check_password_hash(user["password_hash"], "Replacement-Password-84!")
            )
            self.assertEqual(user["session_version"], 1)

        stale_session = self.client.get("/dashboard")
        self.assertEqual(stale_session.status_code, 302)
        with self.client.session_transaction() as browser_session:
            self.assertNotIn("user_id", browser_session)
        reused = self.csrf_post(
            reset_client,
            "/password-reset/complete",
            {
                "token": token,
                "password": "Another-Password-55!",
                "password_confirmation": "Another-Password-55!",
            },
        )
        self.assertEqual(reused.status_code, 400)

    def test_reset_attempts_are_rate_limited(self):
        self.app.extensions["password_reset_rate_limiter"].limit = 1
        first = self.csrf_post(
            self.app.test_client(),
            "/password-reset",
            {"email": "not-found@example.test"},
        )
        self.assertEqual(first.status_code, 302)
        second = self.client.post(
            "/password-reset",
            data={
                "csrf_token": self.csrf(self.client),
                "email": "another@example.test",
            },
        )
        self.assertEqual(second.status_code, 429)

    def test_expired_password_reset_token_cannot_change_password(self):
        with self.app.app_context():
            get_db().execute(
                "UPDATE users SET email = ? WHERE username = 'demo'",
                ("demo@example.test",),
            )
            get_db().commit()
        reset_client = self.app.test_client()
        self.csrf_post(
            reset_client, "/password-reset", {"email": "demo@example.test"}
        )
        _, body = self.latest_email()
        token = body.split("#", 1)[1].splitlines()[0].strip()
        with self.app.app_context():
            get_db().execute(
                "UPDATE password_reset_tokens SET expires_at = '2000-01-01T00:00:00+00:00'"
            )
            get_db().commit()
            old_hash = get_db().execute(
                "SELECT password_hash FROM users WHERE username = 'demo'"
            ).fetchone()["password_hash"]
        response = self.csrf_post(
            reset_client,
            "/password-reset/complete",
            {
                "token": token,
                "password": "Replacement-Password-84!",
                "password_confirmation": "Replacement-Password-84!",
            },
        )
        self.assertEqual(response.status_code, 400)
        with self.app.app_context():
            self.assertEqual(
                get_db().execute(
                    "SELECT password_hash FROM users WHERE username = 'demo'"
                ).fetchone()["password_hash"],
                old_hash,
            )


if __name__ == "__main__":
    unittest.main()
