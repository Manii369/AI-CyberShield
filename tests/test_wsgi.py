import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PASSWORD = "a-new-Passphrase-77"

PROBE = """
import json, re
from wsgi import app
from database import DEMO_USERS

def sign_in(address, username, password):
    client = app.test_client()
    extra = {"base_url": "https://localhost", "headers": {"CF-Connecting-IP": address}}
    page = client.get("/login", **extra)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    answer = client.post("/login", data={"csrf_token": token, "username": username,
                                         "password": password}, **extra)
    return page, answer

page, answer = sign_in("203.0.113.1", "owner", "a-new-Passphrase-77")
demo = [sign_in("203.0.113.2", *user)[1].status_code for user in DEMO_USERS]
for _ in range(6):
    locked = sign_in("203.0.113.3", "owner", "wrong-password")[1].status_code
print(json.dumps({
    "owner": answer.status_code, "demo": demo, "locked": locked,
    "other_visitor": sign_in("203.0.113.4", "owner", "a-new-Passphrase-77")[1].status_code,
    "cookie": answer.headers["Set-Cookie"], "hsts": page.headers.get("Strict-Transport-Security"),
    "mentions_demo": "Demo accounts" in page.text,
}))
"""


VISITOR_PROBE = """
import json, re
from wsgi import app
from database import add_visitor, get_db

def extra(address):
    return {"base_url": "https://localhost", "headers": {"CF-Connecting-IP": address}}

def scan(client, address):
    page = client.get("/scan/url", **extra(address))
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    return client.post("/scan/url", data={"csrf_token": token,
                       "target": "http://paypa1-login.xyz/"}, **extra(address))

def users():
    with app.app_context():
        return get_db().execute("SELECT COUNT(*) FROM users").fetchone()[0]

first, second, third = (app.test_client() for _ in range(3))
model_page = first.get("/intelligence", **extra("203.0.113.1")).text
home = first.get("/", follow_redirects=True, **extra("203.0.113.1"))
looked = users()
link = scan(first, "203.0.113.1").headers["Location"]
result = {
    "opens": [home.status_code, home.request.path], "users_after_looking": looked,
    "own_scan": first.get(link, **extra("203.0.113.1")).status_code,
    "other_visitor": second.get(link, **extra("203.0.113.2")).status_code,
    "trained_on": "59,684 addresses" in model_page, "env_hint": ".env" in model_page,
    "other_history": "paypa1" in second.get("/scans", **extra("203.0.113.2")).text,
}
scan(second, "203.0.113.1"), scan(second, "203.0.113.1")
result["limit_ignores_cookies"] = scan(third, "203.0.113.1").status_code
result["other_address"] = scan(third, "203.0.113.2").status_code
with app.app_context():  # A free host starts again with an empty database.
    get_db().execute("DELETE FROM users")
    get_db().commit()
again = scan(third, "203.0.113.3").headers["Location"]
result["after_wipe"] = first.get(again, **extra("203.0.113.4")).status_code
result["claude"] = app.config["ASSISTANT_USES_CLAUDE"]
with app.app_context():
    for name in ("guest-a", "guest-b", "guest-c"):
        add_visitor(name, 2)
result["kept"] = users()
print(json.dumps(result))
"""


class HostingTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

    def run_probe(self, code=PROBE, **changes):
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("CYBERSHIELD_")}
        env.update({
            "CYBERSHIELD_INSTANCE_DIR": self.temp_dir.name,
            "CYBERSHIELD_REQUIRE_LOGIN": "true",
            "CYBERSHIELD_DEMO_ACCOUNTS": "false",
            "CYBERSHIELD_DEBUG": "false",
            "CYBERSHIELD_THREAT_FEEDS": "false",
            "CYBERSHIELD_CLIENT_IP_HEADER": "CF-Connecting-IP",
            "CYBERSHIELD_SECRET_KEY": "k" * 40,
            "CYBERSHIELD_ADMIN_USER": "owner",
            "CYBERSHIELD_ADMIN_PASSWORD": PASSWORD,
            **changes,
        })
        return subprocess.run([sys.executable, "-c", code], cwd=PROJECT_ROOT, env=env,
                              capture_output=True, text=True, timeout=120)

    def test_public_app_is_locked_down(self):
        done = self.run_probe()
        self.assertEqual(done.returncode, 0, done.stderr)
        result = json.loads(done.stdout.splitlines()[-1])
        self.assertEqual(result["owner"], 302)
        self.assertEqual(result["demo"], [401, 401])
        self.assertEqual(result["locked"], 429)
        self.assertEqual(result["other_visitor"], 302)
        self.assertIn("Secure", result["cookie"])
        self.assertTrue(result["hsts"])
        self.assertFalse(result["mentions_demo"])

    def test_open_app_keeps_visitors_apart(self):
        done = self.run_probe(VISITOR_PROBE, CYBERSHIELD_REQUIRE_LOGIN="false",
                              CYBERSHIELD_ADMIN_USER="", CYBERSHIELD_ADMIN_PASSWORD="",
                              CYBERSHIELD_SCAN_LIMIT="3", ANTHROPIC_API_KEY="unused")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout.splitlines()[-1]), {
            "opens": [200, "/dashboard"], "users_after_looking": 0, "own_scan": 200,
            "other_visitor": 404, "trained_on": True, "env_hint": False, "other_history": False, "limit_ignores_cookies": 429,
            "other_address": 302, "after_wipe": 404, "claude": False, "kept": 2,
        })

    def test_unsafe_settings_stop_the_start(self):
        for changes in (
            {"CYBERSHIELD_DEMO_ACCOUNTS": "true"},
            {"CYBERSHIELD_DEBUG": "true"},
            {"CYBERSHIELD_SECRET_KEY": ""},
            {"CYBERSHIELD_ADMIN_USER": ""},
            {"CYBERSHIELD_ADMIN_PASSWORD": "short"},
            {"CYBERSHIELD_ADMIN_PASSWORD": "CyberShield-Demo-2026!"},
        ):
            with self.subTest(changes=changes):
                done = self.run_probe(**changes)
                self.assertNotEqual(done.returncode, 0)
                self.assertIn("Refusing to start", done.stderr)


if __name__ == "__main__":
    unittest.main()
