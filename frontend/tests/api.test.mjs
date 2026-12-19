import assert from "node:assert/strict";
import { afterEach, test } from "node:test";

const originalFetch = globalThis.fetch;
const originalWindow = globalThis.window;
globalThis.window = {
  SCAMSHIELD_CONFIG: { apiBaseUrl: "http://api.test/" },
  setTimeout,
  clearTimeout
};

const { analyzeMessage, analyzeUrl, checkHealth, ApiError } = await import("../js/api.js");
const { validateMessageInput, validateUrlInput } = await import("../js/scanner.js");

afterEach(() => {
  globalThis.fetch = originalFetch;
});

function successfulAnalysis(overrides = {}) {
  return {
    success: true,
    requestId: "test-request",
    language: "en",
    analysisMethod: "rule_based_baseline",
    riskLevel: "HIGH",
    riskScore: 82,
    summary: "Multiple suspicious indicators were found.",
    reasons: ["Requests sensitive information"],
    suspiciousPhrases: ["verify your account"],
    warningSigns: [{ code: "credential_request", severity: "HIGH", message: "Requests an OTP." }],
    recommendations: ["Do not share the code."],
    ...overrides
  };
}

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

test("message analysis uses the backend route and exact request fields", async () => {
  let captured;
  globalThis.fetch = async (url, options) => {
    captured = { url, options };
    return jsonResponse(successfulAnalysis());
  };

  const result = await analyzeMessage("Urgent: share your OTP.", "en");

  assert.equal(captured.url, "http://api.test/api/analyze/message");
  assert.equal(captured.options.method, "POST");
  assert.deepEqual(JSON.parse(captured.options.body), { message: "Urgent: share your OTP.", language: "en" });
  assert.equal(captured.options.credentials, "omit");
  assert.equal(result.riskLevel, "HIGH");
  assert.equal(result.riskScore, 82);
  assert.equal(result.warningSigns[0].message, "Requests an OTP.");
});

test("URL analysis posts text to the backend without navigating to it", async () => {
  let captured;
  globalThis.fetch = async (url, options) => {
    captured = { url, options };
    return jsonResponse(successfulAnalysis({ riskLevel: "MEDIUM", riskScore: 48 }));
  };

  const result = await analyzeUrl("https://example.com/path", "hi");

  assert.equal(captured.url, "http://api.test/api/analyze/url");
  assert.deepEqual(JSON.parse(captured.options.body), { url: "https://example.com/path", language: "hi" });
  assert.equal(result.riskLevel, "MEDIUM");
  assert.equal(result.riskScore, 48);
});

test("LOW, MEDIUM, and HIGH risk levels are preserved from backend responses", async () => {
  for (const [riskLevel, riskScore] of [["LOW", 12], ["MEDIUM", 48], ["HIGH", 82]]) {
    globalThis.fetch = async () => jsonResponse(successfulAnalysis({ riskLevel, riskScore }));
    const result = await analyzeMessage("Check this message.", "en");
    assert.equal(result.riskLevel, riskLevel);
    assert.equal(result.riskScore, riskScore);
  }
});

test("message and URL input validation matches backend limits and schemes", () => {
  assert.equal(validateMessageInput(""), "Enter a message to analyze.");
  assert.equal(validateMessageInput("A normal message."), "");
  assert.notEqual(validateMessageInput("x".repeat(10001)), "");
  assert.equal(validateUrlInput(""), "Enter a URL to analyze.");
  assert.equal(validateUrlInput("https://example.com"), "");
  assert.equal(validateUrlInput("http://192.0.2.1/path"), "");
  assert.notEqual(validateUrlInput("javascript:alert(1)"), "");
  assert.notEqual(validateUrlInput("example.com"), "");
});

test("health check calls the existing backend health endpoint", async () => {
  let captured;
  globalThis.fetch = async (url, options) => {
    captured = { url, options };
    return jsonResponse({ success: true, status: "ok" });
  };

  const result = await checkHealth();

  assert.equal(captured.url, "http://api.test/api/health");
  assert.equal(captured.options.method, "GET");
  assert.equal(result.status, "ok");
});

test("HTTP errors surface the backend JSON message", async () => {
  globalThis.fetch = async () => jsonResponse({
    success: false,
    error: { code: "invalid_url", message: "URL must use http or https and include a host." }
  }, 400);

  await assert.rejects(
    analyzeUrl("not-a-url", "en"),
    (error) => error instanceof ApiError && error.status === 400 && error.code === "invalid_url"
  );
});

test("malformed and incomplete successful responses never become analysis results", async () => {
  globalThis.fetch = async () => new Response("not-json", { status: 200 });
  await assert.rejects(analyzeMessage("hello", "en"), (error) => error.code === "invalid_json");

  globalThis.fetch = async () => jsonResponse(successfulAnalysis({ riskScore: null }));
  await assert.rejects(analyzeMessage("hello", "en"), (error) => error.code === "incomplete_response");
});

test("network failures return an unavailable error instead of a risk result", async () => {
  globalThis.fetch = async () => {
    throw new TypeError("offline");
  };

  await assert.rejects(
    analyzeMessage("hello", "en"),
    (error) => error instanceof ApiError && error.code === "network_error"
  );
});

process.on("exit", () => {
  if (originalWindow === undefined) delete globalThis.window;
  else globalThis.window = originalWindow;
});
