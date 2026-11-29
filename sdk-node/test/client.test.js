"use strict";

const assert = require("node:assert/strict");
const { afterEach, test } = require("node:test");

const {
  CyberShieldAPIError,
  CyberShieldClient,
  CyberShieldResponseError,
  CyberShieldTransportError,
} = require("../index");

const token = `cs_live_0123456789ab.${"a".repeat(43)}`;
const testEvent = {
  event_type: "integration_test",
  risk_level: "low",
  action_taken: "allowed",
  metadata: { method: "POST", route: "integration_check", status: 200 },
};
const originalFetch = global.fetch;

afterEach(() => {
  global.fetch = originalFetch;
});

test("sends a structured event with bearer auth, timeout, and idempotency", async () => {
  let requestUrl;
  let requestOptions;
  global.fetch = async (url, options) => {
    requestUrl = url;
    requestOptions = options;
    return new Response(
      JSON.stringify({
        data: { event_id: 42, duplicate: false, test_event: true },
      }),
      { status: 201, headers: { "content-type": "application/json" } },
    );
  };

  const client = new CyberShieldClient(
    "https://shield.example.test",
    token,
    { timeoutMs: 1200 },
  );
  const result = await client.submitEvent(testEvent, {
    idempotencyKey: "test-submit-0001",
  });

  assert.equal(requestUrl, "https://shield.example.test/api/v1/ingest/events");
  assert.equal(requestOptions.headers.Authorization, `Bearer ${token}`);
  assert.equal(requestOptions.headers["Idempotency-Key"], "test-submit-0001");
  assert.equal(requestOptions.redirect, "manual");
  assert.equal(requestOptions.signal.aborted, false);
  assert.deepEqual(JSON.parse(requestOptions.body), testEvent);
  assert.equal(result.data.test_event, true);
  assert.ok(!client.toString().includes(token));
});

test("rejects insecure remote URLs and invalid idempotency keys", async () => {
  assert.throws(
    () => new CyberShieldClient("http://remote.example.test", token),
    /HTTPS/,
  );
  assert.doesNotThrow(
    () => new CyberShieldClient("http://localhost:5000", token),
  );
  global.fetch = async () => new Response("{}", { status: 200 });
  const client = new CyberShieldClient("https://shield.example.test", token);
  await assert.rejects(
    client.submitEvent(testEvent, { idempotencyKey: "bad key" }),
    TypeError,
  );
});

test("blocks redirects without forwarding the bearer credential", async () => {
  let options;
  global.fetch = async (_url, requestOptions) => {
    options = requestOptions;
    return new Response(null, {
      status: 302,
      headers: { location: "https://other.example.test/collect" },
    });
  };
  const client = new CyberShieldClient("https://shield.example.test", token);
  await assert.rejects(
    client.submitEvent(testEvent),
    CyberShieldResponseError,
  );
  assert.equal(options.redirect, "manual");
});

test("converts timeout failures to a safe transport error", async () => {
  global.fetch = (_url, { signal }) =>
    new Promise((_, reject) => {
      signal.addEventListener(
        "abort",
        () => reject(new Error(`request failed with ${token}`)),
        { once: true },
      );
    });
  const client = new CyberShieldClient(
    "https://shield.example.test",
    token,
    { timeoutMs: 5 },
  );
  await assert.rejects(
    client.submitEvent(testEvent),
    (error) =>
      error instanceof CyberShieldTransportError &&
      !error.message.includes(token),
  );
});

test("redacts credentials from invalid-token API errors", async () => {
  global.fetch = async () =>
    new Response(
      JSON.stringify({
        error: {
          code: "invalid_token",
          message: `Rejected credential ${token}`,
        },
      }),
      { status: 401 },
    );
  const client = new CyberShieldClient("https://shield.example.test", token);
  await assert.rejects(
    client.submitEvent(testEvent),
    (error) =>
      error instanceof CyberShieldAPIError &&
      error.statusCode === 401 &&
      error.code === "invalid_token" &&
      !error.message.includes(token),
  );
});

test("reports idempotency conflicts and invalid response bodies safely", async () => {
  global.fetch = async () =>
    new Response(
      JSON.stringify({
        error: { code: "idempotency_conflict", message: "Conflict." },
      }),
      { status: 409 },
    );
  const client = new CyberShieldClient("https://shield.example.test", token);
  await assert.rejects(
    client.submitEvent(testEvent),
    (error) =>
      error instanceof CyberShieldAPIError &&
      error.statusCode === 409 &&
      error.code === "idempotency_conflict",
  );

  global.fetch = async () => new Response("not json", { status: 200 });
  await assert.rejects(
    client.submitEvent(testEvent),
    CyberShieldResponseError,
  );
});
