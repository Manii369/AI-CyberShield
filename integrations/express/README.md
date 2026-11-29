# Node.js / Express integration example

The example uses the dependency-free AI CyberShield Node SDK with Express
`>=5.1,<6`. It requires Node.js 20 or newer. The SDK uses the built-in Node
`fetch`, enforces HTTPS outside localhost, applies a timeout, blocks redirects,
and supports caller-provided idempotency keys.

## Local setup

From this directory, install the locked Express and local SDK dependencies:

```bash
npm ci
export CYBERSHIELD_API_URL=http://127.0.0.1:5000
export CYBERSHIELD_API_TOKEN='<workspace token copied once from Workspaces>'
export CYBERSHIELD_TIMEOUT_MS=5000
export INTEGRATION_TEST_TRIGGER_TOKEN="$(node -e 'console.log(require("node:crypto").randomBytes(32).toString("base64url"))')"
npm start
```

From another terminal (with the same trigger token), call:

```bash
curl -X POST http://127.0.0.1:3000/integration-test \
  -H "Authorization: Bearer $INTEGRATION_TEST_TRIGGER_TOKEN"
```

The local test route accepts no event body and is guarded by a separate
constant-time-checked trigger secret. In a customer deployment, use the
application's own authorization for any route that can submit events. Keep
`CYBERSHIELD_API_TOKEN` only on the server; do not log it or expose it in
browser code.

The example reports a fixed `integration_test` event. The existing ingestion
API labels it as a test and does not create a finding. For production event
submissions, call `client.submitEvent(event, { idempotencyKey })` after an
authorized application operation and send only documented summary fields.
Server-side validation, redaction, rate limiting, and workspace attribution
remain in the shared ingestion API; this is not WAF or real-time protection.
