import io
import os
import sqlite3
import tempfile
import unittest
from unittest import mock

from app import create_app
from database import DEMO_USERS
from security.file_scanner import EICAR


class ScanPageTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.folder.name, "test.sqlite3")
        self.app = create_app({
            "TESTING": True, "REQUIRE_LOGIN": True, "PROPAGATE_EXCEPTIONS": False, "SECRET_KEY": "test", "DATABASE": self.path,
            "INSTANCE_DIR": self.folder.name, "ASSISTANT_USES_CLAUDE": False,
            "ML_MODEL_PATH": os.path.join(self.folder.name, "none.joblib"),
            "VIRUSTOTAL_API_KEY": "", "ABUSEIPDB_API_KEY": "", "ALLOW_PRIVATE_TARGETS": False,
        })
        self.client = self.sign_in(0)

    def tearDown(self):
        self.folder.cleanup()

    def sign_in(self, index):
        client = self.app.test_client()
        name, password = DEMO_USERS[index]
        self.post(client, "/login", username=name, password=password)
        return client

    def post(self, client, path, **data):
        client.get("/login")
        with client.session_transaction() as session:
            data["csrf_token"] = session["csrf_token"]
        return client.post(path, data=data, content_type="multipart/form-data" if "file" in data else None)

    def test_every_page_opens(self):
        for path in ("/dashboard", "/scan/url", "/scan/file", "/scan/website", "/scan/reputation",
                     "/scan/dependencies", "/scans", "/scans?kind=url&verdict=clear&page=9", "/alerts",
                     "/reports", "/intelligence", "/assistant", "/test-lab", "/search", "/scans.csv"):
            self.assertEqual(self.client.get(path).status_code, 200, path)

    def test_pages_need_a_session(self):
        visitor = self.app.test_client()
        for path in ("/scan/url", "/scans", "/scans/1", "/alerts", "/reports", "/assistant", "/scans.csv"):
            self.assertEqual(visitor.get(path).headers.get("Location"), "/login", path)
        self.assertEqual(visitor.get("/api/alerts").status_code, 401)
        self.assertEqual(self.post(visitor, "/scan/url", target="example.com").status_code, 401)

    def test_app_opens_without_sign_in_by_default(self):
        self.app.config["REQUIRE_LOGIN"] = False
        visitor = self.app.test_client()
        page = visitor.get("/", follow_redirects=True)
        self.assertEqual(page.request.path, "/dashboard")
        self.assertEqual(page.status_code, 200)
        self.assertNotIn(b"Sign out", page.data)
        self.assertEqual(visitor.get("/login").headers["Location"], "/dashboard")
        self.assertEqual(self.app.test_client().get("/api/alerts").status_code, 200)
        with visitor.session_transaction() as session:
            token = session["csrf_token"]
        scan = visitor.post("/scan/url", data={"csrf_token": token, "target": "http://paypa1-login.xyz/"})
        self.assertEqual(visitor.get(scan.headers["Location"]).status_code, 200)
        self.assertEqual(visitor.post("/scan/url", data={"target": "a.com"}).status_code, 400)

    def test_link_scan_is_saved_and_raises_an_alert(self):
        response = self.post(self.client, "/scan/url", target="http://paypa1-login.xyz/?q=<script>alert(1)</script>")
        self.assertEqual(response.status_code, 302)
        page = self.client.get(response.headers["Location"])
        self.assertIn(b"Malicious", page.data)
        self.assertNotIn(b"<script>alert(1)", page.data)
        self.assertIn(b"paypa1-login.xyz", self.client.get("/alerts").data)

    def test_file_scan(self):
        response = self.post(self.client, "/scan/file", file=(io.BytesIO(EICAR), "eicar.txt"))
        self.assertIn(b"EICAR", self.client.get(response.headers["Location"]).data)
        self.assertEqual(self.post(self.client, "/scan/file", file=(io.BytesIO(b""), "a.txt")).status_code, 400)

    def test_large_file_is_accepted_and_oversized_file_is_refused(self):
        big = self.post(self.client, "/scan/file", file=(io.BytesIO(os.urandom(2_000_000)), "a.bin"))
        self.assertEqual(big.status_code, 302)
        huge = self.post(self.client, "/scan/file", file=(io.BytesIO(bytes(11 * 1024 * 1024)), "a.bin"))
        self.assertEqual(huge.status_code, 413)

    def test_invalid_input_returns_to_the_form(self):
        for path, field, value in (("/scan/url", "target", "not a url"), ("/scan/reputation", "target", "10.0.0.1"),
                                   ("/scan/dependencies", "manifest", "nothing here")):
            response = self.post(self.client, path, **{field: value})
            self.assertEqual(response.status_code, 400, path)
            self.assertIn(value.encode(), response.data)

    def test_website_scan_needs_permission_and_a_public_target(self):
        self.assertIn(b"Confirm that you are allowed", self.post(self.client, "/scan/website", target="a.com").data)
        local = self.post(self.client, "/scan/website", target="127.0.0.1", authorised="1")
        self.assertIn(b"cannot be scanned", local.data)

    def test_users_cannot_see_or_delete_each_others_scans(self):
        location = self.post(self.client, "/scan/url", target="https://plain-example.org").headers["Location"]
        other = self.sign_in(1)
        self.assertEqual(other.get(location).status_code, 404)
        self.assertEqual(other.get(location + "/export.json").status_code, 404)
        self.assertEqual(self.post(other, location + "/delete").status_code, 404)
        self.assertEqual(self.client.get(location + "/export.json").get_json()["kind"], "url")
        self.assertEqual(self.post(self.client, location + "/delete").status_code, 302)
        self.assertEqual(self.client.get(location).status_code, 404)

    def test_csv_export_neutralises_formulas(self):
        self.post(self.client, "/scan/file", file=(io.BytesIO(b"hello"), "=cmd().txt"))
        self.assertIn(b"'=cmd().txt", self.client.get("/scans.csv").data)

    def test_scan_limit(self):
        self.app.extensions["scan_limiter"].limit = 1
        self.assertEqual(self.post(self.client, "/scan/url", target="a.com").status_code, 302)
        self.assertEqual(self.post(self.client, "/scan/url", target="a.com").status_code, 429)

    def test_blocked_attack_alerts_once_within_ten_minutes(self):
        for _ in range(3):
            self.assertEqual(self.post(self.client, "/search", query="' OR 1=1 --").status_code, 400)
        data = self.client.get("/api/alerts").get_json()
        self.assertEqual(data["unread"], 1)
        self.post(self.client, "/alerts/read")
        self.assertEqual(self.client.get("/api/alerts").get_json()["unread"], 0)

    def test_assistant_guide(self):
        self.assertEqual(self.post(self.client, "/assistant", question="What is phishing?").status_code, 302)
        page = self.client.get("/assistant").data
        self.assertIn(b"Built-in guide", page)
        self.assertEqual(self.post(self.client, "/assistant", question="").status_code, 400)

    # Bugs found in the audit

    def test_non_ascii_csrf_token_is_rejected_cleanly(self):
        response = self.client.post("/login", data={"csrf_token": "é", "username": "demo", "password": "x"})
        self.assertEqual(response.status_code, 400)

    def test_oversized_request_returns_413(self):
        response = self.client.post("/login", data={"username": "x" * 20000})
        self.assertEqual(response.status_code, 413)

    def test_password_may_contain_attack_text(self):
        visitor = self.app.test_client()
        response = self.post(visitor, "/login", username="demo", password="x' or 1=1 --")
        self.assertEqual(response.status_code, 401)

    def test_database_is_created_on_first_start(self):
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM users").fetchone()[0], 2)

    def test_attack_outside_form_values_is_detected(self):
        self.assertEqual(self.client.get("/x/<script>alert(1)</script>").status_code, 400)
        self.assertEqual(self.client.get("/login?<script>=1").status_code, 400)
        self.assertEqual(self.client.post("/login", json={"a": ["' OR 1=1 --"]}).status_code, 400)
        self.assertEqual(self.client.get("/login", headers={"User-Agent": "<script>"}).status_code, 400)

    def test_error_pages_use_the_app_design(self):
        response = self.client.get("/missing")
        self.assertEqual(response.status_code, 404)
        self.assertIn(b"Page not found", response.data)

    def test_set_password_command(self):
        runner = self.app.test_cli_runner()
        self.assertNotEqual(runner.invoke(args=["set-password", "mani", "--password", "short"]).exit_code, 0)
        self.assertEqual(runner.invoke(
            args=["set-password", "mani", "--password", "a-long-pass-phrase"]).exit_code, 0)
        visitor = self.app.test_client()
        self.assertEqual(self.post(visitor, "/login", username="mani", password="a-long-pass-phrase").status_code, 302)

    def test_demo_passwords_stop_working_when_demo_accounts_are_off(self):
        self.app.config["DEMO_ACCOUNTS"] = False
        name, password = DEMO_USERS[0]
        self.assertEqual(self.post(self.app.test_client(), "/login", username=name, password=password).status_code, 401)

    def test_unexpected_error_shows_a_safe_page(self):
        with mock.patch("scans.scan_url", side_effect=RuntimeError("secret detail")):
            response = self.post(self.client, "/scan/url", target="a.com")
        self.assertEqual(response.status_code, 500)
        self.assertNotIn(b"secret detail", response.data)


if __name__ == "__main__":
    unittest.main()
