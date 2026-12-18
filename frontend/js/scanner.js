import { analyzeMessage, analyzeUrl } from "./api.js";
import { getSupportedLanguage } from "./language.js";

function createElement(tagName, className, text) {
  const element = document.createElement(tagName);
  if (className) element.className = className;
  if (typeof text === "string") element.textContent = text;
  return element;
}

function addListSection(parent, heading, items, className = "") {
  if (!items.length) return;
  const section = createElement("section", "result-detail " + className);
  section.appendChild(createElement("h4", "", heading));
  const list = createElement("ul", "result-list");
  for (const item of items) list.appendChild(createElement("li", "", item));
  section.appendChild(list);
  parent.appendChild(section);
}

function addPhraseSection(parent, phrases) {
  if (!phrases.length) return;
  const section = createElement("section", "result-detail");
  section.appendChild(createElement("h4", "", "Suspicious phrases"));
  const list = createElement("ul", "phrase-list");
  for (const phrase of phrases) list.appendChild(createElement("li", "", phrase));
  section.appendChild(list);
  parent.appendChild(section);
}

function addWarningSection(parent, warningSigns) {
  if (!warningSigns.length) return;
  const section = createElement("section", "result-detail");
  section.appendChild(createElement("h4", "", "Warning signs"));
  const list = createElement("ul", "warning-list");
  for (const warning of warningSigns) {
    const item = createElement("li", "warning-item");
    const copy = createElement("span", "warning-copy", warning.message);
    item.appendChild(copy);
    if (warning.severity) {
      const severity = createElement("span", "severity-tag", warning.severity);
      item.appendChild(severity);
    }
    list.appendChild(item);
  }
  section.appendChild(list);
  parent.appendChild(section);
}

function renderAnalysis(container, result) {
  const card = createElement("article", "result-card result-card--" + result.riskLevel.toLowerCase());
  card.setAttribute("aria-label", result.riskLevel + " risk analysis result");

  const header = createElement("div", "result-header");
  const headingGroup = createElement("div", "result-heading-group");
  headingGroup.appendChild(createElement("p", "result-kicker", "Analysis result"));
  headingGroup.appendChild(createElement("h3", "result-risk-title", result.riskLevel + " risk"));
  const summary = createElement("p", "result-summary", result.summary);
  const badge = createElement("span", "risk-badge risk-badge--" + result.riskLevel.toLowerCase(), result.riskLevel);
  const score = createElement("div", "risk-score");
  score.setAttribute("aria-label", "Assessment score " + Math.round(result.riskScore) + " out of 100");
  score.appendChild(createElement("span", "risk-score-value", String(Math.round(result.riskScore))));
  score.appendChild(createElement("span", "risk-score-label", "out of 100"));
  header.append(headingGroup, score);
  card.appendChild(header);
  card.appendChild(badge);
  card.appendChild(summary);

  addListSection(card, "Reasons for detection", result.reasons);
  addPhraseSection(card, result.suspiciousPhrases);
  addWarningSection(card, result.warningSigns);
  addListSection(card, "Safety recommendations", result.recommendations, "result-detail--recommendations");
  card.appendChild(createElement("p", "result-disclaimer", "This assessment score is not a probability or a guarantee that content is safe."));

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
    createElement("h3", "", "Analysis unavailable"),
    createElement("p", "", message || "The analysis could not be completed. Please try again.")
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

function bindScanner({
  formId,
  inputId,
  languageId,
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
  const language = document.getElementById(languageId);
  const errorElement = document.getElementById(errorId);
  const result = document.getElementById(resultId);
  const clearButton = document.querySelector('[data-clear="' + clearType + '"]');
  const submitButton = form.querySelector('button[type="submit"]');
  const label = submitButton.querySelector(".button-label");
  const spinner = submitButton.querySelector(".button-spinner");
  const countElement = clearType === "message" ? document.getElementById("message-count") : null;
  let busy = false;

  const updateCharacterCount = () => {
    if (countElement) countElement.textContent = input.value.length + " / " + maximumLength.toLocaleString();
  };
  const hideResult = () => {
    result.hidden = true;
    result.replaceChildren();
  };
  const setBusy = (value) => {
    busy = value;
    form.setAttribute("aria-busy", String(value));
    submitButton.disabled = value;
    clearButton.disabled = value;
    spinner.hidden = !value;
    label.textContent = value ? "Analyzing…" : submitLabel;
  };

  input.addEventListener("input", () => {
    clearInlineError(errorElement, input);
    hideResult();
    updateCharacterCount();
  });
  language.addEventListener("change", hideResult);
  clearButton.addEventListener("click", () => {
    if (busy) return;
    form.reset();
    clearInlineError(errorElement, input);
    hideResult();
    updateCharacterCount();
    input.focus();
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;

    const value = input.value.trim();
    const validationError = validate(value);
    if (validationError) {
      errorElement.textContent = validationError;
      input.setAttribute("aria-invalid", "true");
      hideResult();
      input.focus();
      return;
    }

    clearInlineError(errorElement, input);
    hideResult();
    setBusy(true);
    try {
      const response = await analyze(value, getSupportedLanguage(language.value));
      renderAnalysis(result, response);
      scrollToResult(result);
    } catch (error) {
      renderUnavailable(result, error && typeof error.message === "string" ? error.message : "");
      scrollToResult(result);
    } finally {
      setBusy(false);
    }
  });

  updateCharacterCount();
}

export function validateMessageInput(value) {
  if (!value) return "Enter a message to analyze.";
  if (value.length > 10000) return "Messages must be 10,000 characters or fewer.";
  return "";
}

export function validateUrlInput(value) {
  if (!value) return "Enter a URL to analyze.";
  if (value.length > 4096) return "URLs must be 4,096 characters or fewer.";
  try {
    const parsed = new URL(value);
    if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) {
      return "Enter a complete HTTP or HTTPS URL.";
    }
  } catch {
    return "Enter a valid HTTP or HTTPS URL, including its domain.";
  }
  return "";
}

export function initScanners() {
  bindScanner({
    formId: "message-form",
    inputId: "message-input",
    languageId: "message-language",
    errorId: "message-error",
    resultId: "message-result",
    clearType: "message",
    submitLabel: "Analyze Message",
    maximumLength: 10000,
    validate: validateMessageInput,
    analyze: analyzeMessage
  });
  bindScanner({
    formId: "url-form",
    inputId: "url-input",
    languageId: "url-language",
    errorId: "url-error",
    resultId: "url-result",
    clearType: "url",
    submitLabel: "Analyze URL",
    maximumLength: 4096,
    validate: validateUrlInput,
    analyze: analyzeUrl
  });
}
