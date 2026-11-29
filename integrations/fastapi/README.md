# FastAPI integration example

This example submits a fixed test event through the existing authenticated
ingestion API and Python SDK. It requires Python 3.10+, FastAPI `>=0.110,<1`,
and Uvicorn `>=0.29,<1`. The SDK enforces HTTPS except for localhost,
configures a request timeout, blocks redirects, and redacts credentials from
errors.

## Local setup

From this directory, install the example dependencies and the repository SDK:

```bash
python -m pip install -r requirements.txt
python -m pip install -e ../../sdk
export CYBERSHIELD_API_URL=http://127.0.0.1:5000
export CYBERSHIELD_API_TOKEN='<workspace token copied once from Workspaces>'
export CYBERSHIELD_TIMEOUT_SECONDS=5
export INTEGRATION_TEST_TRIGGER_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python app.py
```

In another terminal, set the same `INTEGRATION_TEST_TRIGGER_TOKEN` and send
the test request:

```bash
curl -X POST http://127.0.0.1:8000/integration-test \
  -H "Authorization: Bearer $INTEGRATION_TEST_TRIGGER_TOKEN"
```

The trigger token protects this sample route; the AI CyberShield credential
stays server-side in the environment. Keep the route on localhost for this
demo. In a customer application, call the SDK after the application's own
authorized operation, and protect any verification route with that app's
authentication. Never log or return the AI CyberShield token.

`integration_test` is identified as a test by the existing API and will not
create a finding. For normal events, send only the documented event summary
fields; the server applies validation, redaction, idempotency, rate limiting,
and workspace attribution. Do not send request bodies, passwords, cookies, or
session tokens. This example reports summaries; it does not scan or protect
the FastAPI service in real time.
