import { timingSafeEqual } from "node:crypto";
import {
  CyberShieldClient,
  CyberShieldError,
} from "@ai-cybershield/node-sdk";

export const runtime = "nodejs";

function isAuthorizedTestRequest(request) {
  const trigger = process.env.INTEGRATION_TEST_TRIGGER_TOKEN;
  if (!trigger) return false;
  const expected = Buffer.from(`Bearer ${trigger}`);
  const supplied = Buffer.from(request.headers.get("authorization") || "");
  return (
    expected.length === supplied.length &&
    timingSafeEqual(expected, supplied)
  );
}

export async function POST(request) {
  if (!isAuthorizedTestRequest(request)) {
    return Response.json({ error: "Unauthorized" }, { status: 401 });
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
    return Response.json({
      eventId: result.data.event_id,
      testEvent: result.data.test_event,
    });
  } catch (error) {
    if (error instanceof CyberShieldError) {
      return Response.json(
        { error: "Event submission failed." },
        { status: 502 },
      );
    }
    throw error;
  }
}
