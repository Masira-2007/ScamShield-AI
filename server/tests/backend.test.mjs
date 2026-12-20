import assert from "node:assert/strict";
import { test } from "node:test";
import { MessageService } from "../messageService.js";
import { URLService } from "../urlService.js";
import { AIProviderError, GeminiInteractionsProvider } from "../aiProviders.js";
import { validateScreenshotUpload } from "../imageValidator.js";
import { RequestValidationError } from "../validators.js";

function validPngBuffer(width = 1, height = 1) {
  const buf = Buffer.alloc(33);
  buf.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  buf.writeUInt32BE(13, 8);
  buf.write("IHDR", 12, "ascii");
  buf.writeUInt32BE(width, 16);
  buf.writeUInt32BE(height, 20);
  buf[24] = 8;
  buf[25] = 2;
  return buf;
}

function validAssessment(overrides = {}) {
  return {
    riskScore: 84,
    riskLevel: "HIGH",
    summary: "Suspicious urgency and credential request detected.",
    reasons: ["Asks for an OTP under urgent threat."],
    suspiciousPhrases: ["urgent", "OTP"],
    warningSigns: [
      { code: "credential_request", severity: "HIGH", message: "Requests a one-time passcode." },
    ],
    recommendations: ["Do not share your OTP."],
    visualContext: "",
    suspiciousIndicators: [],
    inconsistencies: [],
    possibleEditingIndicators: [],
    scamPatterns: ["phishing"],
    uncertainty: "low",
    uncertaintyReasons: [],
    ...overrides,
  };
}

test("MessageService detects scam indicators and respects negation", async () => {
  const service = new MessageService();
  const scam = await service.analyze(
    "URGENT: Your bank account will be locked immediately. Verify and share your OTP now!",
    "en"
  );
  assert.equal(scam.success, true);
  assert.equal(scam.analysisMethod, "rule_based_baseline");
  assert.equal(scam.riskLevel, "HIGH");
  assert.ok(scam.riskScore >= 66);

  const safeReminder = await service.analyze(
    "Security tip: Never share your OTP with anyone.",
    "en"
  );
  assert.equal(safeReminder.riskLevel, "LOW");
  assert.ok(!safeReminder.warningSigns.some((w) => w.code === "credential_request"));
});

test("MessageService supports multilingual indicators across scripts", async () => {
  const service = new MessageService();
  const hindi = await service.analyze("तुरंत अपना ओटीपी भेजें वरना खाता बंद हो जाएगा।", "hi");
  assert.ok(hindi.riskScore >= 40);
  assert.equal(hindi.language, "hi");

  const gujarati = await service.analyze("તાત્કાલિક તમારો OTP શેર કરો, ખાતું બંધ થઈ જશે.", "gu");
  assert.ok(gujarati.riskScore >= 40);
  assert.equal(gujarati.language, "gu");

  const urdu = await service.analyze("فوری اپنا او ٹی پی بھیجیں ورنہ اکاؤنٹ بند ہو جائے گا۔", "ur");
  assert.ok(urdu.riskScore >= 40);
  assert.equal(urdu.language, "ur");
});

test("URLService analyzes phishing structures offline without network access", () => {
  const service = new URLService();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = () => {
    throw new Error("URL scanner must never perform network requests");
  };
  try {
    const suspicious = service.analyze(
      "http://paypal.login.verify.example.tk:8080/signin?redirect=https://evil.example&x=%2540",
      "en"
    );
    assert.equal(suspicious.success, true);
    assert.equal(suspicious.analysisMethod, "rule_based_url_structure");
    assert.equal(suspicious.riskLevel, "HIGH");
    const codes = new Set(suspicious.warningSigns.map((w) => w.code));
    assert.ok(codes.has("no_https"));
    assert.ok(codes.has("lookalike_brand_domain"));
    assert.ok(codes.has("uncommon_tld"));
    assert.ok(codes.has("credential_path"));
    assert.ok(codes.has("redirect_parameter"));
    assert.ok(codes.has("many_subdomains"));
    assert.ok(codes.has("unusual_port"));
    assert.ok(codes.has("url_obfuscation"));

    const ipUrl = service.analyze("http://192.0.2.10/login", "en");
    assert.ok(ipUrl.warningSigns.some((w) => w.code === "ip_address_host"));

    assert.throws(
      () => service.analyze("javascript:alert(1)", "en"),
      (err) => err instanceof RequestValidationError && err.code === "invalid_url"
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("validateScreenshotUpload validates PNG headers and rejects invalid uploads", () => {
  const png = validPngBuffer(120, 80);
  const ok = validateScreenshotUpload({
    originalname: "shot.png",
    mimetype: "image/png",
    buffer: png,
  });
  assert.equal(ok.mimeType, "image/png");
  assert.equal(ok.imageBytes.length, png.length);

  assert.throws(
    () =>
      validateScreenshotUpload({
        originalname: "fake.png",
        mimetype: "image/png",
        buffer: Buffer.from("not a png"),
      }),
    (err) => err instanceof RequestValidationError && err.code === "invalid_image"
  );

  assert.throws(
    () =>
      validateScreenshotUpload({
        originalname: "shot.svg",
        mimetype: "image/svg+xml",
        buffer: Buffer.from("<svg/>"),
      }),
    (err) => err instanceof RequestValidationError && err.code === "unsupported_image"
  );

  assert.throws(
    () =>
      validateScreenshotUpload({
        originalname: "shot.png",
        mimetype: "image/jpeg",
        buffer: png,
      }),
    (err) => err instanceof RequestValidationError && err.code === "invalid_image_type"
  );

  assert.throws(
    () =>
      validateScreenshotUpload(
        { originalname: "huge.png", mimetype: "image/png", buffer: validPngBuffer(10, 10) },
        10
      ),
    (err) => err instanceof RequestValidationError && err.code === "file_too_large"
  );
});

test("GeminiInteractionsProvider calls Interactions API with gemini-helium and handles errors", async () => {
  let capturedArgs;
  const mockClient = {
    interactions: {
      create: async (args) => {
        capturedArgs = args;
        return { output_text: JSON.stringify(validAssessment()) };
      },
    },
  };

  const provider = new GeminiInteractionsProvider("test-key", "gemini-1.5-flash", 10, mockClient);
  // Deprecated model is safely routed to gemini-3.5-flash-lite.
  assert.equal(provider.model, "gemini-3.5-flash-lite");

  const result = await provider.analyzeMessage("Urgent share OTP", "en");
  assert.equal(result.riskLevel, "HIGH");
  assert.equal(capturedArgs.model, "gemini-3.5-flash-lite");
  assert.equal(capturedArgs.store, false);
  assert.equal(capturedArgs.generation_config.thinking_level, "minimal");
  assert.equal(capturedArgs.response_format.mime_type, "application/json");

  await provider.analyzeImage(validPngBuffer(10, 10), "image/png", "en");
  assert.equal(capturedArgs.input[0].type, "image");
  assert.equal(capturedArgs.input[0].mime_type, "image/png");
  assert.equal(capturedArgs.input[0].data, validPngBuffer(10, 10).toString("base64"));
  assert.equal(capturedArgs.input[1].type, "text");
  assert.equal(provider.lastReachable, true);

  // Fallback behavior when provider fails with auth error
  const failingProvider = new GeminiInteractionsProvider("test-key", "gemini-3.5-flash-lite", 10, {
    interactions: {
      create: async () => {
        const err = new Error("API_KEY_INVALID");
        err.status = 401;
        throw err;
      },
    },
  });
  const service = new MessageService(failingProvider);
  const fallback = await service.analyze("Urgent: share your OTP immediately.", "en");
  assert.equal(fallback.analysisMethod, "rule_based_baseline");
  assert.ok(fallback.analysisNote.includes("local scam-detection rules") || fallback.analysisNote.includes("local detection"));

  // Translation uses fast model directly; explicit gemini-helium timeout fails over to fast model
  const calls = [];
  const failoverProvider = new GeminiInteractionsProvider("test-key", "gemini-helium", 10, {
    interactions: {
      create: async (args) => {
        calls.push(args.model);
        if (args.model === "gemini-helium") {
          const err = new Error("timed out");
          err.name = "TimeoutError";
          throw err;
        }
        if (args.response_format?.schema?.properties?.translatedText) {
          return { output_text: JSON.stringify({ translatedText: "अपना ओटीपी साझा न करें।" }) };
        }
        return { output_text: JSON.stringify(validAssessment()) };
      },
    },
  });
  const translated = await failoverProvider.translateText("Do not share your OTP.", "hi");
  assert.equal(translated, "अपना ओटीपी साझा न करें।");
  assert.deepEqual(calls, ["gemini-3.5-flash-lite"]);

  calls.length = 0;
  const recovered = await failoverProvider.analyzeMessage("Urgent share OTP", "en");
  assert.equal(recovered.riskLevel, "HIGH");
  assert.deepEqual(calls, ["gemini-helium", "gemini-3.5-flash-lite"]);

  // Single retry on invalid/empty response succeeds without failing immediately
  let invalidAttempts = 0;
  const retryProvider = new GeminiInteractionsProvider("test-key", "gemini-3.5-flash-lite", 10, {
    interactions: {
      create: async () => {
        invalidAttempts += 1;
        if (invalidAttempts === 1) return { output_text: "not-json" };
        return { output_text: JSON.stringify(validAssessment()) };
      },
    },
  });
  const retried = await retryProvider.analyzeMessage("Urgent share OTP", "en");
  assert.equal(retried.riskLevel, "HIGH");
  assert.equal(invalidAttempts, 2);
});

test("GeminiInteractionsProvider.fromEnvironment supports both GEMINI_API_KEY and SCAMSHIELD_GEMINI_KEY", () => {
  const prevPrimary = process.env.GEMINI_API_KEY;
  const prevFallback = process.env.SCAMSHIELD_GEMINI_KEY;
  const prevModel = process.env.SCAMSHIELD_GEMINI_MODEL;
  const prevCurrentModel = process.env.GEMINI_MODEL;
  try {
    delete process.env.GEMINI_API_KEY;
    process.env.SCAMSHIELD_GEMINI_KEY = "dummy-fallback-key";
    process.env.SCAMSHIELD_GEMINI_MODEL = "gemini-3.5-flash-lite";
    process.env.GEMINI_MODEL = "gemini-3.8-flash";
    const fromFallback = GeminiInteractionsProvider.fromEnvironment();
    assert.equal(fromFallback.isConfigured, true);
    assert.equal(fromFallback.keySource, "SCAMSHIELD_GEMINI_KEY");
    assert.equal(fromFallback.model, "gemini-3.8-flash");

    delete process.env.GEMINI_MODEL;
    assert.equal(GeminiInteractionsProvider.fromEnvironment().model, "gemini-3.5-flash-lite");

    process.env.GEMINI_API_KEY = "dummy-primary-key";
    const fromPrimary = GeminiInteractionsProvider.fromEnvironment();
    assert.equal(fromPrimary.isConfigured, true);
    assert.equal(fromPrimary.keySource, "GEMINI_API_KEY");
    assert.equal(fromPrimary.model, "gemini-3.5-flash-lite");
  } finally {
    if (prevPrimary === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = prevPrimary;
    if (prevFallback === undefined) delete process.env.SCAMSHIELD_GEMINI_KEY;
    else process.env.SCAMSHIELD_GEMINI_KEY = prevFallback;
    if (prevModel === undefined) delete process.env.SCAMSHIELD_GEMINI_MODEL;
    else process.env.SCAMSHIELD_GEMINI_MODEL = prevModel;
    if (prevCurrentModel === undefined) delete process.env.GEMINI_MODEL;
    else process.env.GEMINI_MODEL = prevCurrentModel;
  }
});

test("Gemini provider classifies DNS, authentication, quota, and malformed-response failures safely", async () => {
  async function runFailure(makeError) {
    let attempts = 0;
    let failureCode = null;
    const provider = new GeminiInteractionsProvider("mock-secret", "gemini-3.5-flash-lite", 20, {
      interactions: {
        create: async () => {
          attempts += 1;
          throw makeError();
        },
      },
    });
    await assert.rejects(provider.analyzeMessage("Harmless message", "en"), (error) => {
      assert.ok(error instanceof AIProviderError);
      failureCode = error.failureCode;
      assert.doesNotMatch(error.message, /mock-secret/);
      return true;
    });
    return { provider, attempts, failureCode };
  }

  const dns = await runFailure(() => {
    const error = new TypeError("fetch failed");
    error.cause = Object.assign(new Error("lookup failed"), { code: "ENOTFOUND" });
    return error;
  });
  assert.equal(dns.provider.lastReachable, false);
  assert.equal(dns.attempts, 2);
  assert.equal(dns.failureCode, "provider_network_error");

  const auth = await runFailure(() => Object.assign(new Error("credentials rejected"), { status: 401 }));
  assert.equal(auth.provider.lastReachable, true);
  assert.equal(auth.attempts, 1);
  assert.equal(auth.failureCode, "provider_auth_failed");

  const credits = await runFailure(() => Object.assign(new Error("billing credit balance exhausted"), {
    status: 429,
    error: { status: "CREDIT_BALANCE_EXHAUSTED" },
  }));
  assert.equal(credits.provider.lastReachable, true);
  assert.equal(credits.attempts, 1);
  assert.equal(credits.failureCode, "provider_credits_exhausted");

  const limited = await runFailure(() => Object.assign(new Error("request rate limited"), { status: 429 }));
  assert.equal(limited.failureCode, "provider_rate_limited");
  assert.equal(limited.attempts, 2);

  let invalidAttempts = 0;
  const invalidProvider = new GeminiInteractionsProvider("mock-secret", "gemini-3.5-flash-lite", 20, {
    interactions: { create: async () => { invalidAttempts += 1; return { output_text: "not-json" }; } },
  });
  await assert.rejects(invalidProvider.analyzeMessage("Harmless message", "en"), (error) => {
    assert.ok(error instanceof AIProviderError);
    assert.equal(error.failureCode, "provider_invalid_response");
    return true;
  });
  assert.equal(invalidAttempts, 2);
  assert.equal(invalidProvider.lastReachable, true);
});
