import { analyzeMessage, analyzeScreenshot, analyzeUrl } from "./api.js";
import { getSelectedLanguage, t } from "./language.js";

const BLOCKING_SCREENSHOT_PROVIDER_ISSUES = new Set([
  "provider_credits_exhausted",
  "provider_auth_failed",
  "provider_model_unavailable"
]);

export function isScreenshotAnalysisAvailable(capabilities) {
  return Boolean(
    capabilities?.serviceAvailable
    && capabilities.screenshotVLMEndpoint
    && capabilities.screenshotImageValidation
    && capabilities.screenshotVLM
    && !BLOCKING_SCREENSHOT_PROVIDER_ISSUES.has(capabilities.aiProviderIssue)
  );
}

function createElement(tagName, className, text) {
  const element = document.createElement(tagName);
  if (className) element.className = className;
  if (typeof text === "string") element.textContent = text;
  return element;
}

function addListSection(parent, heading, items, className = "") {
  if (!items.length) return;
  const section = createElement("section", "result-detail " + className);
  section.appendChild(createElement("h4", "", t(heading)));
  const list = createElement("ul", "result-list");
  for (const item of items) list.appendChild(createElement("li", "", item));
  section.appendChild(list);
  parent.appendChild(section);
}

function addPhraseSection(parent, phrases) {
  if (!phrases.length) return;
  const section = createElement("section", "result-detail");
  section.appendChild(createElement("h4", "", t("resultPhrases")));
  const list = createElement("ul", "phrase-list");
  for (const phrase of phrases) list.appendChild(createElement("li", "", phrase));
  section.appendChild(list);
  parent.appendChild(section);
}

function addWarningSection(parent, warningSigns) {
  if (!warningSigns.length) return;
  const section = createElement("section", "result-detail");
  section.appendChild(createElement("h4", "", t("resultWarnings")));
  const list = createElement("ul", "warning-list");
  for (const warning of warningSigns) {
    const item = createElement("li", "warning-item");
    const copy = createElement("span", "warning-copy", warning.message);
    item.appendChild(copy);
    if (warning.severity) {
      const severityKey = { LOW: "riskLowLabel", MEDIUM: "riskMediumLabel", HIGH: "riskHighLabel" }[warning.severity];
      const severity = createElement("span", "severity-tag", severityKey ? t(severityKey) : warning.severity);
      item.appendChild(severity);
    }
    list.appendChild(item);
  }
  section.appendChild(list);
  parent.appendChild(section);
}

function renderAnalysis(container, result) {
  const card = createElement("article", "result-card result-card--" + result.riskLevel.toLowerCase());
  card.setAttribute("aria-label", t("risk" + result.riskLevel[0] + result.riskLevel.slice(1).toLowerCase()) + " · " + t("resultKicker"));

  const header = createElement("div", "result-header");
  const headingGroup = createElement("div", "result-heading-group");
  headingGroup.appendChild(createElement("p", "result-kicker", t("resultKicker")));
  headingGroup.appendChild(createElement("h3", "result-risk-title", t("risk" + result.riskLevel[0] + result.riskLevel.slice(1).toLowerCase())));
  const summary = createElement("p", "result-summary", result.summary);
  const badge = createElement("span", "risk-badge risk-badge--" + result.riskLevel.toLowerCase(), t("risk" + result.riskLevel[0] + result.riskLevel.slice(1).toLowerCase()));
  const score = createElement("div", "risk-score");
  score.setAttribute("aria-label", t("assessmentScore") + " " + Math.round(result.riskScore) + " " + t("scoreLabel"));
  score.appendChild(createElement("span", "risk-score-value", String(Math.round(result.riskScore))));
  score.appendChild(createElement("span", "risk-score-label", t("scoreLabel")));
  header.append(headingGroup, score);
  card.appendChild(header);
  card.appendChild(badge);
  card.appendChild(summary);

  const methodLabels = {
    rule_based_url_structure: "methodUrl",
    rule_based_baseline: "methodRules",
    rule_based_fallback: "methodFallback",
    nlp_rules_and_ml: "methodMl",
    nlp_rules_and_ml_fallback: "methodMlFallback",
    ai_assisted_openai: "methodAi",
    ai_assisted_gemini: "methodGemini",
    openai_vlm: "methodVlm",
    gemini_vlm: "methodGeminiVlm"
  };
  if (methodLabels[result.analysisMethod]) {
    card.appendChild(createElement("p", "result-method", t(methodLabels[result.analysisMethod])));
  }
  if (result.analysisNote) card.appendChild(createElement("p", "result-note", result.analysisNote));

  addListSection(card, "resultReasons", result.reasons);
  addPhraseSection(card, result.suspiciousPhrases);
  addWarningSection(card, result.warningSigns);
  if (result.visualContext) {
    const section = createElement("section", "result-detail");
    section.appendChild(createElement("h4", "", t("resultContext")));
    section.appendChild(createElement("p", "result-summary", result.visualContext));
    card.appendChild(section);
  }
  addListSection(card, "resultVisual", result.suspiciousIndicators);
  addListSection(card, "resultInconsistencies", result.inconsistencies);
  addListSection(card, "resultEditing", result.possibleEditingIndicators);
  addListSection(card, "resultPatterns", result.scamPatterns);
  if (result.uncertainty) {
    const uncertaintyLabel = {
      low: t("uncertaintyLow"),
      moderate: t("uncertaintyModerate"),
      high: t("uncertaintyHigh")
    }[result.uncertainty] || result.uncertainty;
    const uncertaintyText = result.uncertaintyReasons.length
      ? t("uncertainty") + ": " + uncertaintyLabel + ". " + result.uncertaintyReasons.join(" ")
      : t("uncertainty") + ": " + uncertaintyLabel + ". " + t("uncertaintyNotCalibrated");
    card.appendChild(createElement("p", "result-note", uncertaintyText));
  }
  addListSection(card, "resultRecommendations", result.recommendations, "result-detail--recommendations");
  card.appendChild(createElement("p", "result-disclaimer", t("resultDisclaimer")));
  container.replaceChildren(card);
  container.hidden = false;
}

function renderUnavailable(container, message) {
  const card = createElement("article", "analysis-error");
  card.setAttribute("role", "alert");
  const icon = createElement("span", "analysis-error-icon", "!");
  icon.setAttribute("aria-hidden", "true");
  card.append(icon, createElement("div", "", ""));
  const copy = card.lastElementChild;
  copy.append(
    createElement("h3", "", t("unavailable")),
    createElement("p", "", message || t("errorGeneric"))
  );
  container.replaceChildren(card);
  container.hidden = false;
}

function clearInlineError(errorElement, inputElement) {
  errorElement.textContent = "";
  inputElement.removeAttribute("aria-invalid");
}

function scrollToResult(result) {
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  result.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "nearest" });
}

function apiErrorTranslationKey(error) {
  const keyByCode = {
    network_error: "errorNetwork",
    timeout: "errorTimeout",
    invalid_json: "errorResponse",
    unexpected_response: "errorResponse",
    incomplete_response: "errorResponse",
    invalid_url: "errorInvalidUrl",
    unsupported_language: "errorUnsupportedLanguage",
    invalid_image: "errorImage",
    invalid_image_type: "errorImage",
    image_content_mismatch: "errorImage",
    unsupported_image: "errorImage",
    empty_file: "validateImageEmpty",
    file_too_large: "errorTooLarge",
    image_validation_unavailable: "errorImageValidation",
    vlm_not_configured: "errorProvider",
    provider_auth_failed: "providerAuthError",
    provider_credits_exhausted: "providerCreditsError",
    provider_rate_limited: "providerRateLimitedError",
    provider_model_unavailable: "providerModelError",
    provider_timeout: "errorTimeout",
    provider_network_error: "providerUnavailableError",
    provider_invalid_response: "errorResponse",
    provider_unavailable: "providerUnavailableError",
    vlm_unavailable: "errorProvider",
    request_too_large: "errorTooLarge"
  };
  return keyByCode[error?.code] || "errorGeneric";
}

function bindScanner({
  formId,
  inputId,
  errorId,
  resultId,
  clearType,
  submitLabel,
  maximumLength,
  validate,
  analyze
}) {
  const form = document.getElementById(formId);
  const input = document.getElementById(inputId);
  const errorElement = document.getElementById(errorId);
  const result = document.getElementById(resultId);
  const clearButton = document.querySelector('[data-clear="' + clearType + '"]');
  const submitButton = form.querySelector('button[type="submit"]');
  const label = submitButton.querySelector(".button-label");
  const spinner = submitButton.querySelector(".button-spinner");
  const countElement = clearType === "message" ? document.getElementById("message-count") : null;
  let busy = false;
  let lastResponse = null;
  let lastErrorKey = null;

  const updateCharacterCount = () => {
    if (countElement) {
      const format = (number) => new Intl.NumberFormat(getSelectedLanguage()).format(number);
      countElement.textContent = t("characterCount")
        .replace("{current}", format(input.value.length))
        .replace("{maximum}", format(maximumLength));
    }
  };
  const hideResult = () => {
    lastErrorKey = null;
    result.hidden = true;
    result.replaceChildren();
  };
  const setBusy = (value) => {
    busy = value;
    form.setAttribute("aria-busy", String(value));
    submitButton.disabled = value;
    clearButton.disabled = value;
    spinner.hidden = !value;
    label.textContent = value ? t("analyzing") : t(submitLabel);
  };

  input.addEventListener("input", () => {
    clearInlineError(errorElement, input);
    lastResponse = null;
    lastErrorKey = null;
    hideResult();
    updateCharacterCount();
  });
  window.addEventListener("scamshield:language-changed", () => {
    updateCharacterCount();
    if (input.getAttribute("aria-invalid") === "true") {
      errorElement.textContent = validate(input.value.trim());
    }
    label.textContent = busy ? t("analyzing") : t(submitLabel);
    if (lastResponse) renderAnalysis(result, lastResponse);
    else if (lastErrorKey) renderUnavailable(result, t(lastErrorKey));
  });
  clearButton.addEventListener("click", () => {
    if (busy) return;
    form.reset();
    clearInlineError(errorElement, input);
    lastResponse = null;
    lastErrorKey = null;
    hideResult();
    updateCharacterCount();
    input.focus();
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;

    const value = input.value;
    const validationError = validate(value);
    if (validationError) {
      errorElement.textContent = validationError;
      input.setAttribute("aria-invalid", "true");
      hideResult();
      input.focus();
      return;
    }

    clearInlineError(errorElement, input);
    lastResponse = null;
    lastErrorKey = null;
    hideResult();
    setBusy(true);
    try {
      const response = await analyze(value, "en");
      lastResponse = response;
      renderAnalysis(result, response);
      scrollToResult(result);
    } catch (error) {
      lastResponse = null;
      lastErrorKey = apiErrorTranslationKey(error);
      const fallbackText =
        getSelectedLanguage() === "en" && error?.message
          ? error.message
          : t(lastErrorKey);
      renderUnavailable(result, fallbackText);
      scrollToResult(result);
    } finally {
      setBusy(false);
    }
  });

  updateCharacterCount();
}

export function validateMessageInput(value) {
  if (!value.trim()) return t("validateMessage");
  if (value.length > 10000) return t("validateMessageLength");
  return "";
}

export function validateUrlInput(value) {
  if (!value.trim()) return t("validateUrl");
  if (value.length > 4096) return t("validateUrlLength");
  if (value !== value.trim()) return t("validateUrlFormat");
  try {
    const parsed = new URL(value);
    if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) {
      return t("validateUrlFormat");
    }
  } catch {
    return t("validateUrlFormat");
  }
  return "";
}

export function initScanners() {
  bindScanner({
    formId: "message-form",
    inputId: "message-input",
    errorId: "message-error",
    resultId: "message-result",
    clearType: "message",
    submitLabel: "analyzeMessage",
    maximumLength: 10000,
    validate: validateMessageInput,
    analyze: analyzeMessage
  });
  bindScanner({
    formId: "url-form",
    inputId: "url-input",
    errorId: "url-error",
    resultId: "url-result",
    clearType: "url",
    submitLabel: "analyzeUrl",
    maximumLength: 4096,
    validate: validateUrlInput,
    analyze: analyzeUrl
  });
  initScreenshotScanner();
}

let screenshotMaxBytes = 4_200_000;
const SCREENSHOT_TYPES = new Map([
  ["image/jpeg", [".jpg", ".jpeg"]],
  ["image/png", [".png"]],
  ["image/webp", [".webp"]]
]);

export function validateScreenshotInput(file) {
  const errorKey = screenshotInputErrorKey(file);
  return errorKey ? t(errorKey) : "";
}

function screenshotInputErrorKey(file) {
  if (!file) return "validateImage";
  const extension = file.name.toLowerCase().slice(file.name.lastIndexOf("."));
  const extensions = SCREENSHOT_TYPES.get(file.type);
  if (!extensions || !extensions.includes(extension)) return "validateImageType";
  if (file.size < 1) return "validateImageEmpty";
  if (file.size > screenshotMaxBytes) return "validateImageSize";
  return null;
}

function screenshotLimitLabel() {
  return new Intl.NumberFormat(getSelectedLanguage(), { maximumFractionDigits: 1 })
    .format(screenshotMaxBytes / 1_000_000);
}

function screenshotMessage(key) {
  return t(key).replace("{maximum}", screenshotLimitLabel());
}

function initScreenshotScanner() {
  const form = document.getElementById("screenshot-form");
  if (!form) return;

  const input = document.getElementById("screenshot-input");
  const dropZone = document.getElementById("screenshot-drop-zone");
  const placeholder = document.getElementById("screenshot-placeholder");
  const preview = document.getElementById("screenshot-preview");
  const previewImage = document.getElementById("screenshot-preview-image");
  const fileName = document.getElementById("screenshot-file-name");
  const fileSize = document.getElementById("screenshot-file-size");
  const errorElement = document.getElementById("screenshot-error");
  const result = document.getElementById("screenshot-result");
  const status = document.getElementById("screenshot-status");
  const formatLimit = document.getElementById("screenshot-format-limit");
  const submitButton = document.getElementById("screenshot-submit");
  const submitLabel = submitButton.querySelector(".button-label");
  const spinner = submitButton.querySelector(".button-spinner");
  const clearButton = document.getElementById("screenshot-clear");
  const replaceButton = document.getElementById("screenshot-replace");
  let selectedFile = null;
  let previewUrl = "";
  let busy = false;
  let capabilities = null;
  let lastResponse = null;
  let lastErrorKey = null;
  let selectionErrorKey = null;

  const capabilityMessage = () => {
    if (!capabilities) return t("statusChecking");
    if (!capabilities.serviceAvailable) return t("statusBackendMissing");
    const providerIssueKeys = {
      provider_credits_exhausted: "providerCreditsError",
      provider_auth_failed: "providerAuthError",
      provider_model_unavailable: "providerModelError"
    };
    if (Object.hasOwn(providerIssueKeys, capabilities.aiProviderIssue)) {
      return t(providerIssueKeys[capabilities.aiProviderIssue]);
    }
    if (!capabilities.screenshotVLMEndpoint) return t("statusEndpointMissing");
    if (!capabilities.screenshotImageValidation) return t("statusPillowMissing");
    if (!capabilities.screenshotVLM) return t("statusKeyMissing");
    return "";
  };
  const canAnalyze = () => isScreenshotAnalysisAvailable(capabilities);
  const updateSubmitButton = () => {
    submitButton.disabled = busy || !selectedFile || !canAnalyze();
  };
  const updateStatus = (complete = false) => {
    if (complete) {
      status.textContent = t("statusComplete");
      return;
    }
    const unavailable = capabilityMessage();
    status.textContent = selectedFile
      ? canAnalyze() ? t("statusReady") : unavailable
      : unavailable || t("statusConnected");
  };

  const updateFileSize = () => {
    if (!selectedFile) return;
    fileSize.textContent = `${new Intl.NumberFormat(getSelectedLanguage(), { maximumFractionDigits: 2 }).format(selectedFile.size / 1_000_000)} MB`;
  };
  const updateFormatLimit = () => {
    if (formatLimit) formatLimit.textContent = screenshotMessage("formatLimit");
  };

  const setBusy = (value) => {
    busy = value;
    form.setAttribute("aria-busy", String(value));
    updateSubmitButton();
    clearButton.disabled = value || !selectedFile;
    replaceButton.disabled = value;
    input.disabled = value;
    spinner.hidden = !value;
    submitLabel.textContent = value ? t("analyzingScreenshot") : t("analyzeScreenshot");
  };
  const hideResult = () => {
    lastResponse = null;
    lastErrorKey = null;
    result.hidden = true;
    result.replaceChildren();
  };
  const clearSelection = () => {
    selectedFile = null;
    input.value = "";
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    previewUrl = "";
    previewImage.removeAttribute("src");
    fileName.textContent = "";
    fileSize.textContent = "";
    preview.hidden = true;
    placeholder.hidden = false;
    errorElement.textContent = "";
    selectionErrorKey = null;
    input.removeAttribute("aria-invalid");
    clearButton.disabled = true;
    updateSubmitButton();
    hideResult();
    updateStatus();
  };
  const selectFile = (file) => {
    if (busy) return;
    hideResult();
    selectionErrorKey = screenshotInputErrorKey(file);
    if (selectionErrorKey) {
      selectedFile = null;
      input.value = "";
      if (previewUrl) URL.revokeObjectURL(previewUrl);
      previewUrl = "";
      previewImage.removeAttribute("src");
      fileName.textContent = "";
      fileSize.textContent = "";
      preview.hidden = true;
      placeholder.hidden = false;
      clearButton.disabled = true;
      updateSubmitButton();
      errorElement.textContent = screenshotMessage(selectionErrorKey);
      input.setAttribute("aria-invalid", "true");
      updateStatus();
      return;
    }
    selectedFile = file;
    selectionErrorKey = null;
    input.value = "";
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    previewUrl = URL.createObjectURL(file);
    previewImage.src = previewUrl;
    fileName.textContent = file.name;
    updateFileSize();
    preview.hidden = false;
    placeholder.hidden = true;
    errorElement.textContent = "";
    input.removeAttribute("aria-invalid");
    clearButton.disabled = false;
    updateSubmitButton();
    updateStatus();
  };

  input.addEventListener("change", () => {
    const file = input.files?.[0];
    if (file) selectFile(file);
  });
  clearButton.addEventListener("click", () => {
    if (!busy) clearSelection();
  });
  replaceButton.addEventListener("click", () => {
    if (!busy) input.click();
  });
  for (const eventName of ["dragenter", "dragover"]) {
    dropZone.addEventListener(eventName, (event) => {
      event.preventDefault();
      if (!busy) dropZone.classList.add("is-dragging");
    });
  }
  for (const eventName of ["dragleave", "drop"]) {
    dropZone.addEventListener(eventName, (event) => {
      event.preventDefault();
      dropZone.classList.remove("is-dragging");
    });
  }
  dropZone.addEventListener("drop", (event) => {
    if (!busy && event.dataTransfer?.files?.[0]) selectFile(event.dataTransfer.files[0]);
  });
  window.addEventListener("scamshield:capabilities", (event) => {
    capabilities = event.detail || {};
    const configuredMaximum = capabilities.screenshotMaxBytes;
    if (Number.isSafeInteger(configuredMaximum) && configuredMaximum > 0 && configuredMaximum <= 4_300_000) {
      screenshotMaxBytes = configuredMaximum;
    }
    updateFormatLimit();
    updateSubmitButton();
    updateStatus();
  });
  window.addEventListener("scamshield:language-changed", () => {
    updateFileSize();
    updateFormatLimit();
    if (selectionErrorKey) errorElement.textContent = screenshotMessage(selectionErrorKey);
    if (busy) {
      status.textContent = t("statusSending");
      submitLabel.textContent = t("analyzingScreenshot");
    } else {
      updateStatus();
      submitLabel.textContent = t("analyzeScreenshot");
    }
    if (lastResponse) renderAnalysis(result, lastResponse);
    else if (lastErrorKey) renderUnavailable(result, screenshotMessage(lastErrorKey));
  });
  window.addEventListener("pagehide", () => {
    if (previewUrl) URL.revokeObjectURL(previewUrl);
  }, { once: true });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;
    const validationError = validateScreenshotInput(selectedFile);
    if (validationError) {
      selectionErrorKey = screenshotInputErrorKey(selectedFile);
      errorElement.textContent = validationError;
      input.setAttribute("aria-invalid", "true");
      return;
    }
    const unavailable = capabilityMessage();
    if (unavailable) {
      renderUnavailable(result, unavailable);
      return;
    }
    errorElement.textContent = "";
    selectionErrorKey = null;
    hideResult();
    lastErrorKey = null;
    setBusy(true);
    const requestLanguage = "en";
    status.textContent = t("statusSending");
    try {
      const response = await analyzeScreenshot(selectedFile, requestLanguage);
      lastResponse = response;
      renderAnalysis(result, response);
      updateStatus(true);
      scrollToResult(result);
    } catch (error) {
      lastResponse = null;
      lastErrorKey = apiErrorTranslationKey(error);
      const isAiTransient =
        error?.code === "provider_timeout" ||
        error?.code === "timeout" ||
        error?.code === "provider_unavailable" ||
        error?.code === "provider_network_error" ||
        error?.code === "provider_rate_limited";
      const baseMessage =
        getSelectedLanguage() === "en" && error?.message
          ? error.message
          : screenshotMessage(lastErrorKey);
      const displayMessage =
        isAiTransient && getSelectedLanguage() === "en"
          ? `${baseMessage} Live visual analysis could not be completed, so no risk score was generated. Do not trust the screenshot until you verify it through an official channel.`
          : baseMessage;
      renderUnavailable(result, displayMessage);
      if (BLOCKING_SCREENSHOT_PROVIDER_ISSUES.has(error?.code)) {
        capabilities = {
          ...capabilities,
          aiProviderIssue: error.code,
          screenshotVLM: false
        };
        updateSubmitButton();
        updateStatus();
      } else {
        status.textContent = t("statusFailed");
      }
      scrollToResult(result);
    } finally {
      setBusy(false);
    }
  });

  clearSelection();
  updateFormatLimit();
}
