import assert from "node:assert/strict";
import { afterEach, test } from "node:test";

const originalFetch = globalThis.fetch;
const originalWindow = globalThis.window;
globalThis.window = {
  SCAMSHIELD_CONFIG: { apiBaseUrl: "http://api.test/" },
  setTimeout,
  clearTimeout
};

const { analyzeMessage, analyzeScreenshot, analyzeUrl, checkHealth, ApiError } = await import("../js/api.js");
const {
  isScreenshotAnalysisAvailable,
  validateMessageInput,
  validateScreenshotInput,
  validateUrlInput
} = await import("../js/scanner.js");
const { translateText } = await import("../js/api.js");
const { SUPPORTED_LANGUAGES, translationCoverage } = await import("../js/language.js");
const { translate } = await import("../js/translations.js");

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

  const exactUrl = "https://example.com/path?next=%E0%A4%B9%E0%A4%BF";
  const result = await analyzeUrl(exactUrl, "en");

  assert.equal(captured.url, "http://api.test/api/analyze/url");
  assert.deepEqual(JSON.parse(captured.options.body), { url: exactUrl, language: "en" });
  assert.equal(result.riskLevel, "MEDIUM");
  assert.equal(result.riskScore, 48);
});

test("screenshot analysis posts multipart image data without opening or storing it", async () => {
  let captured;
  globalThis.fetch = async (url, options) => {
    captured = { url, options };
    return jsonResponse(successfulAnalysis({
      analysisMethod: "openai_vlm",
      visualContext: "A payment notice is visible.",
      suspiciousIndicators: ["Urgent payment wording."],
      uncertainty: "moderate",
      uncertaintyReasons: ["Sender details are not visible."]
    }));
  };
  const image = new Blob(["test image bytes"], { type: "image/png" });
  Object.defineProperty(image, "name", { value: "notice.png" });

  const result = await analyzeScreenshot(image, "en");

  assert.equal(captured.url, "http://api.test/api/analyze/screenshot");
  assert.equal(captured.options.method, "POST");
  assert.equal(captured.options.credentials, "omit");
  assert.equal(captured.options.headers, undefined);
  assert.ok(captured.options.body instanceof FormData);
  assert.equal(captured.options.body.get("file").name, "notice.png");
  assert.equal(captured.options.body.get("language"), "en");
  assert.equal(result.analysisMethod, "openai_vlm");
  assert.equal(result.visualContext, "A payment notice is visible.");
  assert.deepEqual(result.suspiciousIndicators, ["Urgent payment wording."]);
  assert.equal(result.uncertainty, "moderate");
});

test("screenshot API rejects a missing file before creating a request", async () => {
  await assert.rejects(
    analyzeScreenshot(null, "en"),
    (error) => error instanceof ApiError && error.code === "invalid_file"
  );
});

test("screenshot API preserves the provider credits error for an honest UI message", async () => {
  globalThis.fetch = async () => jsonResponse({
    success: false,
    error: {
      code: "provider_credits_exhausted",
      message: "Live AI is unavailable because the provider account has no available API credits."
    }
  }, 429);

  const image = new Blob(["test image bytes"], { type: "image/png" });
  Object.defineProperty(image, "name", { value: "notice.png" });
  await assert.rejects(
    analyzeScreenshot(image, "en"),
    (error) => error instanceof ApiError
      && error.status === 429
      && error.code === "provider_credits_exhausted"
      && error.message.includes("no available API credits")
  );
});

test("screenshot analysis is unavailable when provider configuration or credits block VLM", () => {
  const ready = {
    serviceAvailable: true,
    screenshotVLMEndpoint: true,
    screenshotImageValidation: true,
    screenshotVLM: true,
    aiProviderIssue: null
  };
  assert.equal(isScreenshotAnalysisAvailable(ready), true);

  for (const aiProviderIssue of [
    "provider_credits_exhausted",
    "provider_auth_failed",
    "provider_model_unavailable"
  ]) {
    assert.equal(
      isScreenshotAnalysisAvailable({ ...ready, aiProviderIssue }),
      false,
      aiProviderIssue
    );
  }
  assert.equal(isScreenshotAnalysisAvailable({ ...ready, serviceAvailable: false }), false);
  assert.equal(isScreenshotAnalysisAvailable({ ...ready, screenshotVLM: false }), false);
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
  assert.notEqual(validateUrlInput(" https://example.com "), "");
});

test("screenshot input validation accepts only bounded JPG, PNG, and WEBP images", () => {
  assert.notEqual(validateScreenshotInput(null), "");
  assert.equal(validateScreenshotInput({ name: "screen.png", type: "image/png", size: 10 }), "");
  assert.equal(validateScreenshotInput({ name: "screen.jpg", type: "image/jpeg", size: 10 }), "");
  assert.equal(validateScreenshotInput({ name: "screen.webp", type: "image/webp", size: 10 }), "");
  assert.equal(validateScreenshotInput({ name: "over-four-mb.png", type: "image/png", size: 4_100_000 }), "");
  assert.notEqual(validateScreenshotInput({ name: "file.svg", type: "image/svg+xml", size: 10 }), "");
  assert.notEqual(validateScreenshotInput({ name: "fake.png", type: "image/jpeg", size: 10 }), "");
  assert.equal(validateScreenshotInput({ name: "limit.png", type: "image/png", size: 4_000_000 }), "");
  assert.notEqual(validateScreenshotInput({ name: "large.png", type: "image/png", size: 4_200_001 }), "");
});

test("health check calls the existing backend health endpoint", async () => {
  let captured;
  globalThis.fetch = async (url, options) => {
    captured = { url, options };
    return jsonResponse({
      success: true,
      status: "ok",
      capabilities: { aiMessageAnalysis: false, aiTranslation: false, aiProviderIssue: "provider_credits_exhausted", aiProvider: "gemini", geminiConfigured: true, geminiReachable: null, screenshotVLMEndpoint: true, screenshotVLM: false, screenshotImageValidation: true, screenshotMaxBytes: 4_200_000 }
    });
  };

  const result = await checkHealth();

  assert.equal(captured.url, "http://api.test/api/health");
  assert.equal(captured.options.method, "GET");
  assert.equal(result.status, "ok");
  assert.equal(result.capabilities.screenshotVLM, false);
  assert.equal(result.capabilities.aiTranslation, false);
  assert.equal(result.capabilities.aiProviderIssue, "provider_credits_exhausted");
  assert.equal(result.capabilities.aiProvider, "gemini");
  assert.equal(result.capabilities.geminiConfigured, true);
  assert.equal(result.capabilities.geminiReachable, null);
  assert.equal(result.capabilities.screenshotVLMEndpoint, true);
  assert.equal(result.capabilities.screenshotMaxBytes, 4_200_000);
});

test("translation sends source text and target code to the backend", async () => {
  let captured;
  const source = "HIGH risk\nDo not share your OTP.";
  globalThis.fetch = async (url, options) => {
    captured = { url, options };
    return jsonResponse({
      success: true,
      sourceLanguage: "en",
      targetLanguage: "gu",
      translatedText: "ઊંચું જોખમ\nતમારો OTP શેર ન કરો."
    });
  };

  const result = await translateText(source, "gu");

  assert.equal(captured.url, "http://api.test/api/translate");
  assert.equal(captured.options.method, "POST");
  assert.deepEqual(JSON.parse(captured.options.body), { text: source, targetLanguage: "gu" });
  assert.equal(result.translatedText, "ઊંચું જોખમ\nતમારો OTP શેર ન કરો.");
});

test("translation rejects malformed success responses", async () => {
  globalThis.fetch = async () => jsonResponse({ success: true, translatedText: "wrong language" });
  await assert.rejects(translateText("Review this.", "ur"), (error) => error.code === "incomplete_response");
});

test("all ten site dictionaries cover every interface key and Urdu is RTL", async () => {
  assert.deepEqual(SUPPORTED_LANGUAGES.map(({ value }) => value), ["en", "hi", "gu", "bn", "mr", "te", "ta", "ur", "kn", "ml"]);
  for (const language of SUPPORTED_LANGUAGES) {
    assert.equal(translationCoverage(language.value), true, language.value);
    assert.match(translate("formatLimit", language.value), /\{maximum\}/);
    assert.match(translate("errorTooLarge", language.value), /\{maximum\}/);
    assert.match(translate("validateImageSize", language.value), /\{maximum\}/);
  }
  assert.equal(SUPPORTED_LANGUAGES.find(({ value }) => value === "ur").direction, "rtl");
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

test("same-origin requests send same-origin credentials while cross-origin omits them", async () => {
  const prevConfig = globalThis.window.SCAMSHIELD_CONFIG;
  const prevLocation = globalThis.window.location;
  let capturedCredentials;
  globalThis.fetch = async (_url, options) => {
    capturedCredentials = options.credentials;
    return jsonResponse(successfulAnalysis());
  };
  try {
    globalThis.window.location = { origin: "https://app.example" };
    globalThis.window.SCAMSHIELD_CONFIG = { apiBaseUrl: "https://app.example" };
    await analyzeMessage("Check this.", "en");
    assert.equal(capturedCredentials, "same-origin");

    globalThis.window.SCAMSHIELD_CONFIG = { apiBaseUrl: "" };
    await analyzeMessage("Check this.", "en");
    assert.equal(capturedCredentials, "same-origin");

    globalThis.window.SCAMSHIELD_CONFIG = { apiBaseUrl: "https://other.example" };
    await analyzeMessage("Check this.", "en");
    assert.equal(capturedCredentials, "omit");
  } finally {
    globalThis.window.SCAMSHIELD_CONFIG = prevConfig;
    if (prevLocation === undefined) delete globalThis.window.location;
    else globalThis.window.location = prevLocation;
  }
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
