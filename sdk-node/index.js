"use strict";

const { randomUUID } = require("node:crypto");

const IDEMPOTENCY_KEY = /^[A-Za-z0-9._~-]{8,128}$/;
const ERROR_CODE = /^[a-z][a-z0-9_]{0,63}$/;
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
const MAX_RESPONSE_BYTES = 64 * 1024;
const MAX_TIMEOUT_MS = 2 ** 31 - 1;

class CyberShieldError extends Error {}

class CyberShieldAPIError extends CyberShieldError {
  constructor(statusCode, code, message) {
    super(`AI CyberShield API error (${statusCode}, ${code}): ${message}`);
    this.name = "CyberShieldAPIError";
    this.statusCode = statusCode;
    this.code = code;
    this.message = message;
  }
}

class CyberShieldTransportError extends CyberShieldError {
  constructor(message) {
    super(message);
    this.name = "CyberShieldTransportError";
  }
}

class CyberShieldResponseError extends CyberShieldError {
  constructor(message) {
    super(message);
    this.name = "CyberShieldResponseError";
  }
}

async function readLimitedResponse(response) {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    totalBytes += value.byteLength;
    if (totalBytes > MAX_RESPONSE_BYTES) {
      try {
        await reader.cancel();
      } catch {
        throw new CyberShieldTransportError(
          "Could not safely finish reading the AI CyberShield response.",
        );
      }
      throw new CyberShieldResponseError(
        "AI CyberShield returned an oversized response.",
      );
    }
    chunks.push(value);
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(combined);
  } catch {
    throw new CyberShieldResponseError(
      "AI CyberShield returned invalid response text.",
    );
  }
}

class CyberShieldClient {
  #apiToken;

  constructor(baseUrl, apiToken, { timeoutMs = 5000 } = {}) {
    if (typeof baseUrl !== "string") {
      throw new TypeError("baseUrl must be an HTTPS URL.");
    }

    let parsedUrl;
    try {
      parsedUrl = new URL(baseUrl);
    } catch {
      throw new TypeError("baseUrl must be an HTTPS URL.");
    }

    if (
      !["https:", "http:"].includes(parsedUrl.protocol) ||
      parsedUrl.username ||
      parsedUrl.password ||
      parsedUrl.search ||
      parsedUrl.hash ||
      (parsedUrl.protocol !== "https:" &&
        !LOCAL_HOSTS.has(parsedUrl.hostname.toLowerCase()))
    ) {
      throw new TypeError(
        "baseUrl must use HTTPS, except for localhost testing.",
      );
    }
    if (
      typeof apiToken !== "string" ||
      apiToken.length === 0 ||
      /\s/.test(apiToken)
    ) {
      throw new TypeError("apiToken must be a non-empty bearer token.");
    }
    if (
      typeof timeoutMs !== "number" ||
      !Number.isFinite(timeoutMs) ||
      timeoutMs <= 0 ||
      timeoutMs > MAX_TIMEOUT_MS
    ) {
      throw new TypeError("timeoutMs must be a positive, finite number.");
    }

    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.timeoutMs = timeoutMs;
    this.#apiToken = apiToken;
  }

  toString() {
    return `CyberShieldClient(baseUrl=${this.baseUrl}, apiToken=[REDACTED])`;
  }

  async submitEvent(event, { idempotencyKey = randomUUID() } = {}) {
    if (event === null || typeof event !== "object" || Array.isArray(event)) {
      throw new TypeError("event must be an object.");
    }
    if (
      typeof idempotencyKey !== "string" ||
      !IDEMPOTENCY_KEY.test(idempotencyKey)
    ) {
      throw new TypeError(
        "idempotencyKey must be 8-128 URL-safe characters.",
      );
    }

    let body;
    try {
      body = JSON.stringify(event);
    } catch {
      throw new TypeError("event must contain JSON-compatible values.");
    }
    if (typeof body !== "string") {
      throw new TypeError("event must contain JSON-compatible values.");
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(
      () => controller.abort(),
      this.timeoutMs,
    );
    try {
      let response;
      try {
        response = await fetch(`${this.baseUrl}/api/v1/ingest/events`, {
          method: "POST",
          headers: {
            Accept: "application/json",
            Authorization: `Bearer ${this.#apiToken}`,
            "Content-Type": "application/json",
            "Idempotency-Key": idempotencyKey,
          },
          body,
          redirect: "manual",
          signal: controller.signal,
        });
      } catch {
        if (controller.signal.aborted) {
          throw new CyberShieldTransportError(
            "The AI CyberShield request timed out.",
          );
        }
        throw new CyberShieldTransportError(
          "Could not reach AI CyberShield.",
        );
      }

      if (response.status >= 300 && response.status < 400) {
        throw new CyberShieldResponseError(
          "AI CyberShield redirected the request; redirects are blocked.",
        );
      }

      let responseText;
      try {
        responseText = await readLimitedResponse(response);
      } catch (error) {
        if (error instanceof CyberShieldError) throw error;
        throw new CyberShieldTransportError(
          "Could not read the AI CyberShield response.",
        );
      }
      let result;
      try {
        result = JSON.parse(responseText);
      } catch {
        throw new CyberShieldResponseError(
          "AI CyberShield returned an invalid JSON response.",
        );
      }
      if (result === null || typeof result !== "object" || Array.isArray(result)) {
        throw new CyberShieldResponseError(
          "AI CyberShield returned an unexpected response.",
        );
      }
      if (!response.ok) {
        throw this.#createAPIError(response.status, result);
      }
      return result;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  #createAPIError(statusCode, result) {
    const error = result.error;
    let code = "request_failed";
    let message = "The event could not be submitted.";
    if (error && typeof error === "object" && !Array.isArray(error)) {
      if (typeof error.code === "string" && ERROR_CODE.test(error.code)) {
        code = error.code;
      }
      if (typeof error.message === "string") {
        message = error.message.slice(0, 240).split(this.#apiToken).join("[REDACTED]");
      }
    }
    return new CyberShieldAPIError(statusCode, code, message);
  }
}

module.exports = {
  CyberShieldAPIError,
  CyberShieldClient,
  CyberShieldError,
  CyberShieldResponseError,
  CyberShieldTransportError,
};
