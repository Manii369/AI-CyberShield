import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError


SDK_PATH = Path(__file__).resolve().parents[1] / "sdk"
if str(SDK_PATH) not in sys.path:
    sys.path.insert(0, str(SDK_PATH))

from cybershield_sdk import (  # noqa: E402
    CyberShieldAPIError,
    CyberShieldClient,
    CyberShieldResponseError,
    CyberShieldTransportError,
)
from cybershield_sdk.client import _NoRedirectHandler  # noqa: E402
from demo_app.app import create_app as create_demo_app  # noqa: E402


class CyberShieldSDKTests(unittest.TestCase):
    def setUp(self):
        self.token = "cs_live_0123456789ab." + "a" * 43
        self.client = CyberShieldClient(
            "https://cybershield.example.test", self.token, timeout=2
        )
        self.event = {
            "event_type": "request_anomaly",
            "risk_level": "medium",
            "action_taken": "rejected",
        }

    def test_submit_event_uses_bearer_header_timeout_and_safe_repr(self):
        response_body = json.dumps(
            {"data": {"event_id": 12, "duplicate": False}}
        ).encode()
        with patch(
            "cybershield_sdk.client._open_without_redirects",
            return_value=io.BytesIO(response_body),
        ) as open_url:
            result = self.client.submit_event(self.event)
        request = open_url.call_args.args[0]
        self.assertEqual(request.headers["Authorization"], f"Bearer {self.token}")
        self.assertEqual(request.headers["Content-type"], "application/json")
        self.assertEqual(open_url.call_args.args[1], 2.0)
        self.assertEqual(result["data"]["event_id"], 12)
        self.assertNotIn(self.token, repr(self.client))

    def test_api_errors_redact_token_and_do_not_include_raw_response(self):
        response = json.dumps(
            {
                "error": {
                    "code": "invalid_token",
                    "message": f"Rejected credential {self.token}",
                }
            }
        ).encode()
        http_error = HTTPError(
            "https://cybershield.example.test/api/v1/ingest/events",
            401,
            "Unauthorized",
            {},
            io.BytesIO(response),
        )
        with patch(
            "cybershield_sdk.client._open_without_redirects",
            side_effect=http_error,
        ):
            with self.assertRaises(CyberShieldAPIError) as raised:
                self.client.submit_event(self.event, "stable-key-0001")
        self.assertEqual(raised.exception.status_code, 401)
        self.assertEqual(raised.exception.code, "invalid_token")
        self.assertNotIn(self.token, str(raised.exception))

    def test_transport_and_invalid_response_errors_are_safe(self):
        with patch(
            "cybershield_sdk.client._open_without_redirects",
            side_effect=URLError(f"failed for {self.token}"),
        ):
            with self.assertRaises(CyberShieldTransportError) as raised:
                self.client.submit_event(self.event, "stable-key-0002")
        self.assertNotIn(self.token, str(raised.exception))

        with patch(
            "cybershield_sdk.client._open_without_redirects",
            return_value=io.BytesIO(b"not-json"),
        ):
            with self.assertRaises(CyberShieldResponseError):
                self.client.submit_event(self.event, "stable-key-0003")

    def test_sdk_refuses_redirects_to_prevent_credential_forwarding(self):
        handler = _NoRedirectHandler()
        self.assertIsNone(
            handler.redirect_request(
                None, None, 307, "Temporary Redirect", {}, "https://other.test"
            )
        )

    def test_sdk_restricts_transport_and_serialization_inputs(self):
        with self.assertRaises(ValueError):
            CyberShieldClient("http://remote.example.test", self.token)
        with self.assertRaises(ValueError):
            CyberShieldClient("https://user:pass@example.test", self.token)
        with self.assertRaises(ValueError):
            CyberShieldClient("https://example.test", self.token, timeout=float("nan"))
        with self.assertRaises(ValueError):
            CyberShieldClient("https://example.test", self.token, timeout=10**10000)
        with self.assertRaises(ValueError):
            self.client.submit_event({"not_json": object()})
        with self.assertRaises(ValueError):
            self.client.submit_event(self.event, "bad key")


class CustomerDemoAppTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = os.path.join(self.temp_dir.name, "customer.sqlite3")
        self.token = "cs_live_0123456789ab." + "b" * 43
        self.app = create_demo_app(
            {
                "TESTING": True,
                "SECRET_KEY": "customer-demo-test",
                "CUSTOMER_APP_DATABASE": self.database_path,
                "CYBERSHIELD_API_TOKEN": self.token,
                "CYBERSHIELD_API_URL": "http://127.0.0.1:5000",
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def csrf(self):
        self.client.get("/")
        with self.client.session_transaction() as browser_session:
            return browser_session["csrf_token"]

    def test_demo_submits_only_safe_test_event_fields_to_sdk(self):
        with patch("demo_app.app.CyberShieldClient") as client_class:
            client_class.return_value.submit_event.return_value = {
                "data": {"event_id": 42}
            }
            response = self.client.post(
                "/report-event",
                data={"csrf_token": self.csrf()},
                follow_redirects=True,
            )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Integration test event received", response.data)
        event = client_class.return_value.submit_event.call_args.args[0]
        self.assertEqual(event["event_type"], "integration_test")
        self.assertEqual(event["risk_level"], "low")
        self.assertEqual(event["action_taken"], "allowed")
        self.assertNotIn("body", event)
        self.assertNotIn("password", event)
        self.assertNotIn("cookies", event)
        self.assertEqual(client_class.call_args.args[1], self.token)
        with closing(sqlite3.connect(self.database_path)) as db, db:
            stored = db.execute(
                "SELECT event_id, event_type, result FROM customer_demo_events"
            ).fetchone()
            tables = {
                row[0]
                for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
        self.assertEqual(stored, (42, "integration_test", "submitted"))
        self.assertEqual(tables, {"customer_demo_events"})
        self.assertNotIn(self.token, repr(stored))

    def test_demo_database_is_separate_and_missing_token_fails_safely(self):
        self.assertNotEqual(
            self.app.config["CUSTOMER_APP_DATABASE"],
            os.path.join(self.temp_dir.name, "platform.sqlite3"),
        )
        self.app.config["CYBERSHIELD_API_TOKEN"] = ""
        response = self.client.post(
            "/report-event",
            data={"csrf_token": self.csrf()},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Set CYBERSHIELD_API_TOKEN", response.data)
        with closing(sqlite3.connect(self.database_path)) as db, db:
            count = db.execute(
                "SELECT COUNT(*) FROM customer_demo_events"
            ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_demo_refuses_to_use_configured_platform_database(self):
        platform_database = os.path.join(self.temp_dir.name, "platform.sqlite3")
        with patch.dict(os.environ, {"CYBERSHIELD_DATABASE": platform_database}):
            with self.assertRaisesRegex(ValueError, "must be separate"):
                create_demo_app(
                    {
                        "TESTING": True,
                        "CUSTOMER_APP_DATABASE": platform_database,
                    }
                )


if __name__ == "__main__":
    unittest.main()
