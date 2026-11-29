# AI CyberShield Python SDK

This small, dependency-free Python client submits security event summaries to
`POST /api/v1/ingest/events`. It does not collect or submit request bodies,
passwords, cookies, or session tokens.

## Install

From the AI CyberShield repository:

```bash
python -m pip install ./sdk
```

## Submit a safe event

Create a Python SDK integration as a workspace Owner or Admin in **Workspaces**.
Copy the credential when it is displayed; it is shown once. Keep it in a secret
manager or environment variable, not in source control.

Configure `CYBERSHIELD_API_URL` and `CYBERSHIELD_API_TOKEN` in your deployment
environment. Never hard-code or commit the token.

```python
import os

from cybershield_sdk import CyberShieldClient

client = CyberShieldClient(
    os.environ["CYBERSHIELD_API_URL"],
    os.environ["CYBERSHIELD_API_TOKEN"],
    timeout=3.0,
)

result = client.submit_event(
    {
        "event_type": "request_anomaly",
        "risk_level": "medium",
        "action_taken": "rejected",
        "metadata": {
            "method": "POST",
            "route": "checkout",
            "status": 403,
            "parameter_count": 1,
        },
    },
    idempotency_key="checkout-alert-0001",
)
print(result["data"]["event_id"])
```

### Verify a connection

The integration setup page includes an example using the same authenticated
endpoint. Submit an `integration_test` event with low risk and an allowed
action. AI CyberShield labels it as a test in the event history and does not
create a security finding from it.

```python
result = client.submit_event(
    {
        "event_type": "integration_test",
        "risk_level": "low",
        "action_taken": "allowed",
        "metadata": {"method": "POST", "route": "integration_check", "status": 200},
    }
)
assert result["data"]["test_event"] is True
```

If omitted, the SDK creates a unique idempotency key. Retain and re-use your
own key when retrying the same event. Re-use with different event data returns
an API conflict.

The required event properties are `event_type` (lowercase letters, digits, and
underscores), `risk_level` (`low`, `medium`, or `high`), and `action_taken`
(`allowed`, `blocked`, or `rejected`). Optional `occurred_at` must be a
timezone-aware ISO-8601 timestamp. Optional `metadata` accepts only `method`,
`route` (a route label, not a URL or request path), `status`, and
`parameter_count`. Unknown fields, including workspace IDs and raw payload
fields, are rejected. The request body is limited to 8 KiB.

The token is sent only in the HTTPS Authorization header. Plain HTTP is allowed
only for localhost development. The client never logs the token and its
representation redacts it. Redirects are not followed, preventing bearer
credentials from being forwarded to another URL. Configure a positive request
timeout; transport, HTTP, and malformed-response errors use the
`CyberShieldError` subclasses exported by the package.

## Separate sample Flask app

The repository's `demo_app/` is a customer-owned example. Install the SDK,
configure `CYBERSHIELD_API_TOKEN` and `CYBERSHIELD_API_URL`, then run:

```bash
python demo_app/app.py
```

The sample app listens on `127.0.0.1:5001` and keeps its minimal local report
history in `demo_app/instance/customer_demo.sqlite3`, separate from the
CyberShield platform database. Its button submits a fixed integration test
event; it does not inspect or protect the sample app in real time.

The FastAPI example uses this same SDK and ingestion endpoint. See
`integrations/fastapi/README.md` for its supported version range, local setup,
server-side credential configuration, and guarded test-event route.
