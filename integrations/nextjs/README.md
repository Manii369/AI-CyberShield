# Next.js server-side integration example

This App Router Route Handler uses the Node.js SDK from a Node.js server
runtime only. It targets Next.js `15.x` with Node.js 20.9 or newer. The AI
CyberShield token is read from server-only environment variables; never prefix
it with `NEXT_PUBLIC_` or import the SDK from a Client Component.

## Local setup

From this directory:

```bash
npm ci
export CYBERSHIELD_API_URL=http://127.0.0.1:5000
export CYBERSHIELD_API_TOKEN='<workspace token copied once from Workspaces>'
export CYBERSHIELD_TIMEOUT_MS=5000
export INTEGRATION_TEST_TRIGGER_TOKEN="$(node -e 'console.log(require("node:crypto").randomBytes(32).toString("base64url"))')"
npm run dev
```

In a second terminal, set the same trigger token and send a test:

```bash
curl -X POST http://127.0.0.1:3000/api/integration-test \
  -H "Authorization: Bearer $INTEGRATION_TEST_TRIGGER_TOKEN"
```

The sample route accepts no customer-supplied event data and validates a
separate trigger token with a constant-time comparison. It binds the local
development server to loopback. Before exposing any event-submission route in
your application, enforce your own user/session authorization and CSRF policy.
The AI CyberShield credential remains server-side and is never returned to
the browser.

The test event is labelled by the existing ingestion API and cannot create a
finding. Production code should submit summaries after an authorized server
operation using the same API contract. Do not submit request bodies,
passwords, cookies, or session tokens. This integration is event reporting,
not scanning, WAF coverage, or real-time external protection.
