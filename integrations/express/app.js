"use strict";

const { timingSafeEqual } = require("node:crypto");
const express = require("express");
const {
  CyberShieldClient,
  CyberShieldError,
} = require("@ai-cybershield/node-sdk");

const app = express();
app.disable("x-powered-by");

function isAuthorizedTestRequest(request) {
  const trigger = process.env.INTEGRATION_TEST_TRIGGER_TOKEN;
  if (!trigger) return false;
  const expected = Buffer.from(`Bearer ${trigger}`);
  const supplied = Buffer.from(request.get("authorization") || "");
  return (
    expected.length === supplied.length &&
    timingSafeEqual(expected, supplied)
  );
}

app.post("/integration-test", async (request, response) => {
  if (!isAuthorizedTestRequest(request)) {
    return response.sendStatus(401);
  }

  try {
    const client = new CyberShieldClient(
      process.env.CYBERSHIELD_API_URL,
      process.env.CYBERSHIELD_API_TOKEN,
      { timeoutMs: Number(process.env.CYBERSHIELD_TIMEOUT_MS || "5000") },
    );
    const result = await client.submitEvent({
      event_type: "integration_test",
      risk_level: "low",
      action_taken: "allowed",
      metadata: {
        method: "POST",
        route: "integration_check",
        status: 200,
        parameter_count: 0,
      },
    });
    return response.json({
      eventId: result.data.event_id,
      testEvent: result.data.test_event,
    });
  } catch (error) {
    if (error instanceof CyberShieldError) {
      return response.status(502).json({ error: "Event submission failed." });
    }
    throw error;
  }
});

app.listen(
  Number(process.env.PORT || "3000"),
  "127.0.0.1",
  () => {},
);
