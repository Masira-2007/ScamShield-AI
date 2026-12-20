const DEFAULT_API_BASE_URL = "";
const REQUEST_TIMEOUT_MS = 30000;
const SCREENSHOT_TIMEOUT_MS = 45000;
const VALID_RISK_LEVELS = new Set(["LOW", "MEDIUM", "HIGH"]);

export class ApiError extends Error {
  constructor(message, status = 0, code = "request_failed") {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

function getApiBaseUrl() {
  const configured = window.SCAMSHIELD_CONFIG?.apiBaseUrl;
  const raw = typeof configured === "string" ? configured.trim() : DEFAULT_API_BASE_URL;
  return raw === "null" ? "" : raw.replace(/\/+$/, "");
}

function getRequestCredentials() {
  const base = getApiBaseUrl();
  if (!base) return "same-origin";
  const pageOrigin = window.location?.origin;
  if (typeof pageOrigin === "string" && pageOrigin !== "null" && base === pageOrigin.replace(/\/+$/, "")) {
    return "same-origin";
  }
  return "omit";
}

function notifyServiceStatus(available) {
  if (typeof window.dispatchEvent !== "function" || typeof CustomEvent !== "function") return;
  window.dispatchEvent(new CustomEvent("scamshield:service-status", { detail: { available } }));
}

async function readJsonResponse(response) {
  const responseText = await response.text();
  if (!responseText) {
    if (response.status === 504) {
      throw new ApiError("The request timed out before the server responded. Please try again.", response.status, "provider_timeout");
    }
    if (response.status === 502 || response.status === 503) {
      throw new ApiError("The analysis service is temporarily unavailable. Please try again shortly.", response.status, "provider_unavailable");
    }
    throw new ApiError("The analysis service returned an empty response.", response.status, "empty_response");
  }

  try {
    return JSON.parse(responseText);
  } catch {
    if (response.redirected || /text\/html/i.test(response.headers?.get?.("content-type") || "")) {
      throw new ApiError("Your session could not reach the analysis service. Please reload the page and try again.", response.status, "auth_redirect");
    }
    if (response.status === 504) {
      throw new ApiError("The request timed out before the server responded. Please try again.", response.status, "provider_timeout");
    }
    if (response.status === 502 || response.status === 503) {
      throw new ApiError("The analysis service is temporarily unavailable. Please try again shortly.", response.status, "provider_unavailable");
    }
    throw new ApiError("The analysis service returned an invalid response.", response.status, "invalid_json");
  }
}

function errorFromPayload(payload, status) {
  const errorObject = payload && typeof payload === "object" ? payload.error : null;
  const message = errorObject && typeof errorObject.message === "string"
    ? errorObject.message
    : "The analysis request could not be completed. Please try again.";
  const code = errorObject && typeof errorObject.code === "string" ? errorObject.code : "request_failed";
  return new ApiError(message, status, code);
}

function stringList(value) {
  if (!Array.isArray(value)) return [];
  return value.filter((item) => typeof item === "string" && item.trim()).map((item) => item.trim());
}

function optionalString(value) {
  return typeof value === "string" ? value.trim() : "";
}

function normalizeWarningSigns(value) {
  if (!Array.isArray(value)) return [];
  return value
    .filter((item) => item && typeof item === "object" && typeof item.message === "string" && item.message.trim())
    .map((item) => ({
      code: typeof item.code === "string" ? item.code : "",
      severity: typeof item.severity === "string" ? item.severity.toUpperCase() : "",
      message: item.message.trim()
    }));
}

function validateAnalysisPayload(payload) {
  if (!payload || typeof payload !== "object" || payload.success !== true) {
    throw new ApiError("The analysis service returned an unexpected response.", 200, "unexpected_response");
  }

  const riskLevel = typeof payload.riskLevel === "string" ? payload.riskLevel.toUpperCase() : "";
  const riskScore = payload.riskScore;
  if (!VALID_RISK_LEVELS.has(riskLevel) || typeof riskScore !== "number" || !Number.isFinite(riskScore) || riskScore < 0 || riskScore > 100) {
    throw new ApiError("The analysis service returned incomplete risk information.", 200, "incomplete_response");
  }
  if (typeof payload.summary !== "string" || !payload.summary.trim()) {
    throw new ApiError("The analysis service did not return an analysis summary.", 200, "incomplete_response");
  }

  return {
    riskLevel,
    riskScore,
    summary: payload.summary.trim(),
    reasons: stringList(payload.reasons),
    suspiciousPhrases: stringList(payload.suspiciousPhrases),
    warningSigns: normalizeWarningSigns(payload.warningSigns),
    recommendations: stringList(payload.recommendations),
    language: typeof payload.language === "string" ? payload.language : "",
    analysisMethod: typeof payload.analysisMethod === "string" ? payload.analysisMethod : "",
    analysisNote: optionalString(payload.analysisNote),
    analysisComponents: stringList(payload.analysisComponents),
    visualContext: optionalString(payload.visualContext),
    suspiciousIndicators: stringList(payload.suspiciousIndicators),
    inconsistencies: stringList(payload.inconsistencies),
    possibleEditingIndicators: stringList(payload.possibleEditingIndicators),
    scamPatterns: stringList(payload.scamPatterns),
    uncertainty: optionalString(payload.uncertainty),
    uncertaintyReasons: stringList(payload.uncertaintyReasons),
    requestId: typeof payload.requestId === "string" ? payload.requestId : ""
  };
}

async function requestJson(path, options = {}) {
  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  const headers = options.body ? { "Content-Type": "application/json" } : {};

  try {
    const response = await fetch(getApiBaseUrl() + path, {
      method: options.method || "GET",
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
      signal: controller.signal,
      credentials: getRequestCredentials(),
      cache: "no-store"
    });
    notifyServiceStatus(true);
    const payload = await readJsonResponse(response);
    if (!response.ok) throw errorFromPayload(payload, response.status);
    return payload;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error && error.name === "AbortError") {
      throw new ApiError("The request took too long. Please try again.", 0, "timeout");
    }
    notifyServiceStatus(false);
    throw new ApiError("Unable to reach the analysis service. Check that the backend is running and try again.", 0, "network_error");
  } finally {
    window.clearTimeout(timeoutId);
  }
}

async function postAnalysis(path, body) {
  const payload = await requestJson(path, { method: "POST", body });
  return validateAnalysisPayload(payload);
}

async function postScreenshot(file, language) {
  if (!file || typeof file.name !== "string" || typeof file.size !== "number") {
    throw new ApiError("Choose a valid image file to analyze.", 400, "invalid_file");
  }
  if (typeof FormData !== "function") {
    throw new ApiError("Screenshot upload is not supported by this browser.", 0, "unsupported_browser");
  }

  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), SCREENSHOT_TIMEOUT_MS);

  try {
    const form = new FormData();
    form.append("file", file, file.name);
    form.append("language", language);
    const response = await fetch(getApiBaseUrl() + "/api/analyze/screenshot", {
      method: "POST",
      body: form,
      signal: controller.signal,
      credentials: getRequestCredentials(),
      cache: "no-store"
    });
    notifyServiceStatus(true);
    const payload = await readJsonResponse(response);
    if (!response.ok) throw errorFromPayload(payload, response.status);
    return validateAnalysisPayload(payload);
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error && error.name === "AbortError") {
      throw new ApiError("Screenshot analysis took too long. Please try again with a smaller or clearer image.", 0, "timeout");
    }
    notifyServiceStatus(false);
    throw new ApiError("Unable to reach the screenshot analysis service. Check the backend and try again.", 0, "network_error");
  } finally {
    window.clearTimeout(timeoutId);
  }
}

export function analyzeMessage(message, language) {
  return postAnalysis("/api/analyze/message", { message, language });
}

export function analyzeUrl(url, language) {
  return postAnalysis("/api/analyze/url", { url, language });
}

export function analyzeScreenshot(file, language) {
  return postScreenshot(file, language);
}

export async function translateText(text, targetLanguage) {
  if (typeof text !== "string" || !text.trim()) {
    throw new ApiError("Enter English text to translate.", 400, "empty_field");
  }
  if (text.length > 10_000) {
    throw new ApiError("Text exceeds the 10,000 character limit.", 413, "input_too_large");
  }
  const payload = await requestJson("/api/translate", {
    method: "POST",
    body: { text, targetLanguage }
  });
  if (
    payload?.success !== true
    || payload.sourceLanguage !== "en"
    || payload.targetLanguage !== targetLanguage
    || typeof payload.translatedText !== "string"
    || !payload.translatedText.trim()
  ) {
    throw new ApiError("The translation service returned an incomplete response.", 200, "incomplete_response");
  }
  return { translatedText: payload.translatedText, sourceLanguage: "en", targetLanguage };
}

export async function checkHealth() {
  const payload = await requestJson("/api/health");
  if (!payload || payload.success !== true || payload.status !== "ok") {
    throw new ApiError("The analysis service is not ready.", 200, "unhealthy");
  }
  return {
    ...payload,
    capabilities: {
      aiMessageAnalysis: payload.capabilities?.aiMessageAnalysis === true,
      aiTranslation: payload.capabilities?.aiTranslation === true,
      aiProviderIssue: typeof payload.capabilities?.aiProviderIssue === "string"
        ? payload.capabilities.aiProviderIssue
        : null,
      aiProvider: typeof payload.capabilities?.aiProvider === "string"
        ? payload.capabilities.aiProvider
        : null,
      geminiConfigured: payload.capabilities?.geminiConfigured === true,
      geminiReachable: typeof payload.capabilities?.geminiReachable === "boolean"
        ? payload.capabilities.geminiReachable
        : null,
      screenshotVLMEndpoint: payload.capabilities?.screenshotVLMEndpoint === true,
      screenshotVLM: payload.capabilities?.screenshotVLM === true,
      screenshotImageValidation: payload.capabilities?.screenshotImageValidation === true,
      screenshotMaxBytes: Number.isSafeInteger(payload.capabilities?.screenshotMaxBytes)
        ? payload.capabilities.screenshotMaxBytes
        : null
    }
  };
}
