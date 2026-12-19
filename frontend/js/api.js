const DEFAULT_API_BASE_URL = "http://127.0.0.1:5000";
const REQUEST_TIMEOUT_MS = 15000;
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
  return (configured || DEFAULT_API_BASE_URL).trim().replace(/\/+$/, "");
}

function notifyServiceStatus(available) {
  if (typeof window.dispatchEvent !== "function" || typeof CustomEvent !== "function") return;
  window.dispatchEvent(new CustomEvent("scamshield:service-status", { detail: { available } }));
}

async function readJsonResponse(response) {
  const responseText = await response.text();
  if (!responseText) {
    throw new ApiError("The analysis service returned an empty response.", response.status, "empty_response");
  }

  try {
    return JSON.parse(responseText);
  } catch {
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
      credentials: "omit",
      cache: "no-store"
    });
    notifyServiceStatus(true);
    const payload = await readJsonResponse(response);
    if (!response.ok) throw errorFromPayload(payload, response.status);
    return payload;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error && error.name === "AbortError") {
      notifyServiceStatus(false);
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

export function analyzeMessage(message, language) {
  return postAnalysis("/api/analyze/message", { message, language });
}

export function analyzeUrl(url, language) {
  return postAnalysis("/api/analyze/url", { url, language });
}

export async function checkHealth() {
  const payload = await requestJson("/api/health");
  if (!payload || payload.success !== true || payload.status !== "ok") {
    throw new ApiError("The analysis service is not ready.", 200, "unhealthy");
  }
  return payload;
}
