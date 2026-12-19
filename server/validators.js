/** JSON payload validation shared by API route handlers. */

import { LANGUAGE_NAMES, SUPPORTED_LANGUAGE_CODES } from "./languages.js";

export class RequestValidationError extends Error {
  constructor(code, message, status = 400) {
    super(message);
    this.name = "RequestValidationError";
    this.code = code;
    this.message = message;
    this.status = status;
  }
}

export function requiredText(payload, field, maxLength, { preserveWhitespace = false } = {}) {
  if (!payload || typeof payload !== "object" || !Object.hasOwn(payload, field)) {
    throw new RequestValidationError("missing_field", `${field} is required.`);
  }
  const value = payload[field];
  if (typeof value !== "string") {
    throw new RequestValidationError("invalid_field", `${field} must be a string.`);
  }
  if (!value.trim()) {
    throw new RequestValidationError("empty_field", `${field} must not be empty.`);
  }
  if (value.length > maxLength) {
    throw new RequestValidationError(
      "input_too_large",
      `${field} must be ${maxLength} characters or fewer.`,
      413
    );
  }
  return preserveWhitespace ? value : value.trim();
}

export function requestedLanguage(payload, field = "language", { required = false } = {}) {
  const obj = payload && typeof payload === "object" ? payload : {};
  if (required && !Object.hasOwn(obj, field)) {
    throw new RequestValidationError("missing_field", `${field} is required.`);
  }
  const raw = Object.hasOwn(obj, field) ? obj[field] : "en";
  if (typeof raw !== "string") {
    throw new RequestValidationError(
      "invalid_language",
      `${field} must be a supported language code.`
    );
  }
  const language = raw.trim().toLowerCase();
  if (!SUPPORTED_LANGUAGE_CODES.has(language)) {
    const supported = Object.entries(LANGUAGE_NAMES)
      .map(([code, name]) => `${name} (${code})`)
      .join(", ");
    throw new RequestValidationError(
      "unsupported_language",
      `Supported languages are: ${supported}.`
    );
  }
  return language;
}
