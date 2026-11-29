# AI CyberShield Node.js SDK

Dependency-free client for the existing `POST /api/v1/ingest/events` API.
Requires Node.js 20 or newer and uses the built-in `fetch`; it does not add
runtime dependencies.

## Install

From the AI CyberShield repository:

```bash
npm install ./sdk-node
```

Set `CYBERSHIELD_API_URL` and `CYBERSHIELD_API_TOKEN` in the server environment
or a secret manager. Never use a `NEXT_PUBLIC_` variable or include the token
in browser code.

```js
const { CyberShieldClient } = require("@ai-cybershield/node-sdk");

const client = new CyberShieldClient(
  process.env.CYBERSHIELD_API_URL,
  process.env.CYBERSHIELD_API_TOKEN,
  { timeoutMs: 5000 },
);

const result = await client.submitEvent(
  {
    event_type: "request_anomaly",
    risk_level: "medium",
    action_taken: "rejected",
    metadata: {
      method: "POST",
      route: "checkout",
      status: 403,
      parameter_count: 1,
    },
  },
  { idempotencyKey: "checkout-alert-0001" },
);
console.log(result.data.event_id);
```

The client uses bearer authentication, enforces HTTPS except on localhost,
sets a request timeout, blocks redirects, limits response size, and generates
a UUID idempotency key when one is not supplied. It does not log the token;
its string representation redacts it. It reports `CyberShieldAPIError`,
`CyberShieldTransportError`, and `CyberShieldResponseError`. The server remains
the source of truth for event schema validation, normalization, redaction,
rate limiting, and workspace attribution.

For connection checks, send an `integration_test` event with low risk and an
allowed action. The existing API marks it as a test and does not create a
finding. For Express and Next.js examples see `integrations/express/` and
`integrations/nextjs/`.

Run the SDK tests with `npm test` from this directory.
