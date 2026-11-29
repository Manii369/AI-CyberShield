import asyncio
import importlib.util
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


FASTAPI_AVAILABLE = importlib.util.find_spec("fastapi") is not None
HTTPX_AVAILABLE = importlib.util.find_spec("httpx") is not None
SDK_PATH = Path(__file__).resolve().parents[1] / "sdk"
if str(SDK_PATH) not in sys.path:
    sys.path.insert(0, str(SDK_PATH))

from cybershield_sdk import CyberShieldAPIError  # noqa: E402


@unittest.skipUnless(
    FASTAPI_AVAILABLE and HTTPX_AVAILABLE,
    "Install integrations/fastapi/requirements-test.txt to test the optional example.",
)
class FastAPIExampleTests(unittest.TestCase):
    def setUp(self):
        source = (
            Path(__file__).resolve().parents[1]
            / "integrations"
            / "fastapi"
            / "app.py"
        )
        self.module_name = "cybershield_fastapi_integration_example"
        spec = importlib.util.spec_from_file_location(self.module_name, source)
        module = importlib.util.module_from_spec(spec)
        env_patch = patch.dict(
            os.environ,
            {
                "CYBERSHIELD_API_URL": "https://shield.example.test",
                "CYBERSHIELD_API_TOKEN": "api-secret-for-test-only",
                "INTEGRATION_TEST_TRIGGER_TOKEN": "trigger-secret-for-test-only",
            },
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)
        sys.modules[self.module_name] = module
        spec.loader.exec_module(module)
        self.addCleanup(sys.modules.pop, self.module_name, None)
        self.module = module

    def request(self, headers):
        import httpx

        async def send():
            transport = httpx.ASGITransport(app=self.module.app)
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://testserver",
            ) as client:
                return await client.post("/integration-test", headers=headers)

        return asyncio.run(send())

    def test_test_route_requires_separate_trigger_and_sends_only_test_event(self):
        fake_client = Mock()
        fake_client.submit_event.return_value = {
            "data": {"event_id": 17, "test_event": True, "finding_linked": False}
        }
        with patch.object(self.module, "client", fake_client):
            denied = self.request(
                headers={"Authorization": "Bearer incorrect"},
            )
            accepted = self.request(
                headers={"Authorization": "Bearer trigger-secret-for-test-only"},
            )

        self.assertEqual(denied.status_code, 401)
        self.assertEqual(accepted.status_code, 200)
        self.assertTrue(accepted.json()["data"]["test_event"])
        self.assertEqual(
            fake_client.submit_event.call_args.args[0]["event_type"],
            "integration_test",
        )
        self.assertNotIn(b"api-secret-for-test-only", accepted.content)

    def test_api_error_is_returned_without_credentials_or_raw_error_text(self):
        fake_client = Mock()
        fake_client.submit_event.side_effect = CyberShieldAPIError(
            401,
            "invalid_token",
            "Rejected api-secret-for-test-only",
        )
        with patch.object(self.module, "client", fake_client):
            response = self.request(
                headers={"Authorization": "Bearer trigger-secret-for-test-only"},
            )

        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.json()["detail"]["code"], "invalid_token")
        self.assertNotIn(b"api-secret-for-test-only", response.content)


if __name__ == "__main__":
    unittest.main()
