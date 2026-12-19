import { translateText } from "./api.js";
import { getLanguageDirection, getSelectedLanguage, t } from "./language.js";
import { translate } from "./translations.js";

const TARGET_STORAGE_KEY = "scamshield-translation-target";
const MAX_TRANSLATION_LENGTH = 10_000;

function apiErrorTranslationKey(error) {
  const keyByCode = {
    network_error: "errorNetwork",
    timeout: "errorTimeout",
    invalid_json: "errorResponse",
    unexpected_response: "errorResponse",
    incomplete_response: "errorResponse",
    unsupported_language: "errorUnsupportedLanguage",
    translation_not_configured: "translationNoProvider",
    provider_unavailable: "translationError",
    empty_field: "translationEmpty",
    input_too_large: "translationTooLong",
    request_too_large: "translationTooLong",
    internal_error: "translationError"
  };
  return keyByCode[error?.code] || "translationError";
}

function setDirection(target, output, language) {
  const direction = getLanguageDirection(language);
  target.dir = direction;
  output.dir = direction;
  output.lang = language;
}

function formatAnalysis(analysis) {
  const sections = [];
  if (analysis.summary) sections.push(analysis.summary);
  if (analysis.analysisNote) sections.push(analysis.analysisNote);
  if (analysis.reasons?.length) sections.push(`Reasons:\n${analysis.reasons.map((item) => `• ${item}`).join("\n")}`);
  if (analysis.suspiciousPhrases?.length) sections.push(`Suspicious phrases:\n${analysis.suspiciousPhrases.map((item) => `• ${item}`).join("\n")}`);
  if (analysis.warningSigns?.length) {
    sections.push(`Warning signs:\n${analysis.warningSigns.map((item) => `• ${item.message}`).join("\n")}`);
  }
  if (analysis.visualContext) sections.push(`Visible context:\n${analysis.visualContext}`);
  if (analysis.uncertainty) sections.push(`Uncertainty:\n${analysis.uncertainty}`);
  if (analysis.uncertaintyReasons?.length) {
    sections.push(`Reasons for uncertainty:\n${analysis.uncertaintyReasons.map((item) => `• ${item}`).join("\n")}`);
  }
  for (const [label, values] of [
    ["Visual indicators", analysis.suspiciousIndicators],
    ["Visible inconsistencies", analysis.inconsistencies],
    ["Possible editing indicators", analysis.possibleEditingIndicators],
    ["Observed scam patterns", analysis.scamPatterns]
  ]) {
    if (values?.length) sections.push(`${label}:\n${values.map((item) => `• ${item}`).join("\n")}`);
  }
  if (analysis.recommendations?.length) {
    sections.push(`Safety recommendations:\n${analysis.recommendations.map((item) => `• ${item}`).join("\n")}`);
  }
  return sections.join("\n\n");
}

export function initTranslation() {
  const form = document.getElementById("translation-form");
  if (!form) return;

  const input = document.getElementById("translation-input");
  const target = document.getElementById("translation-target");
  const error = document.getElementById("translation-error");
  const outputSection = document.getElementById("translation-output");
  const output = document.getElementById("translation-text");
  const riskPanel = document.getElementById("translation-risk");
  const feedback = document.getElementById("translation-feedback");
  const submit = document.getElementById("translation-submit");
  const submitLabel = submit.querySelector(".button-label");
  const spinner = submit.querySelector(".button-spinner");
  const clear = document.getElementById("translation-clear");
  const copy = document.getElementById("translation-copy");
  let busy = false;
  let activeRisk = null;
  let errorKey = null;

  const showError = (key) => {
    errorKey = key;
    error.textContent = t(key);
  };

  try {
    const stored = window.localStorage.getItem(TARGET_STORAGE_KEY);
    if (stored && [...target.options].some((option) => option.value === stored)) target.value = stored;
    else target.value = getSelectedLanguage() === "en" ? "hi" : getSelectedLanguage();
  } catch {
    target.value = getSelectedLanguage() === "en" ? "hi" : getSelectedLanguage();
  }
  setDirection(target, output, target.value);

  const clearOutput = () => {
    output.textContent = "";
    outputSection.hidden = true;
    outputSection.removeAttribute("aria-busy");
    feedback.textContent = "";
    copy.disabled = true;
    riskPanel.hidden = true;
    riskPanel.textContent = "";
  };

  const setBusy = (value) => {
    busy = value;
    form.setAttribute("aria-busy", String(value));
    submit.disabled = value;
    clear.disabled = value;
    target.disabled = value;
    spinner.hidden = !value;
    submitLabel.textContent = value ? t("translationWorking") : t("translateButton");
  };

  target.addEventListener("change", () => {
    setDirection(target, output, target.value);
    clearOutput();
    try {
      window.localStorage.setItem(TARGET_STORAGE_KEY, target.value);
    } catch {
      // Translation remains available for this page session.
    }
  });

  input.addEventListener("input", () => {
    errorKey = null;
    error.textContent = "";
    input.removeAttribute("aria-invalid");
    activeRisk = null;
    clearOutput();
  });

  clear.addEventListener("click", () => {
    if (busy) return;
    input.value = "";
    errorKey = null;
    error.textContent = "";
    input.removeAttribute("aria-invalid");
    activeRisk = null;
    clearOutput();
    input.focus();
  });

  copy.addEventListener("click", async () => {
    if (copy.disabled || !output.textContent) return;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(output.textContent);
      } else {
        output.focus();
        const selection = window.getSelection();
        const range = document.createRange();
        range.selectNodeContents(output);
        selection.removeAllRanges();
        selection.addRange(range);
        const copied = document.execCommand("copy");
        selection.removeAllRanges();
        if (!copied) throw new Error("copy_unavailable");
      }
      feedback.textContent = t("translationCopied");
    } catch {
      feedback.textContent = t("translationCopyError");
    }
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;
    const text = input.value.trim();
    if (!text) {
      showError("translationEmpty");
      input.setAttribute("aria-invalid", "true");
      input.focus();
      return;
    }
    if (text.length > MAX_TRANSLATION_LENGTH) {
      showError("translationTooLong");
      input.setAttribute("aria-invalid", "true");
      return;
    }

    errorKey = null;
    error.textContent = "";
    input.removeAttribute("aria-invalid");
    clearOutput();
    outputSection.hidden = false;
    outputSection.setAttribute("aria-busy", "true");
    setBusy(true);
    const requestedTarget = target.value;
    try {
      const result = await translateText(text, requestedTarget);
      if (requestedTarget !== target.value) return;
      output.textContent = result.translatedText;
      output.lang = requestedTarget;
      output.dir = getLanguageDirection(requestedTarget);
      if (activeRisk) {
        const label = translate(`risk${activeRisk.level[0]}${activeRisk.level.slice(1).toLowerCase()}`, requestedTarget);
        riskPanel.textContent = `${label} · ${translate("assessmentScore", requestedTarget)}: ${activeRisk.score} ${translate("scoreLabel", requestedTarget)}`;
        riskPanel.lang = requestedTarget;
        riskPanel.dir = getLanguageDirection(requestedTarget);
        riskPanel.hidden = false;
      }
      copy.disabled = false;
    } catch (requestError) {
      outputSection.hidden = true;
      showError(apiErrorTranslationKey(requestError));
    } finally {
      outputSection.removeAttribute("aria-busy");
      setBusy(false);
    }
  });

  window.addEventListener("scamshield:language-changed", () => {
    clearOutput();
    if (errorKey) error.textContent = t(errorKey);
    target.value = getSelectedLanguage() === "en" ? "hi" : getSelectedLanguage();
    setDirection(target, output, target.value);
    try {
      window.localStorage.setItem(TARGET_STORAGE_KEY, target.value);
    } catch {
      // Keep the selected target in this session.
    }
    if (!busy) submitLabel.textContent = t("translateButton");
  });

  window.addEventListener("scamshield:translate-result", (event) => {
    const analysis = event.detail?.analysis;
    if (!analysis || typeof analysis !== "object") return;
    const report = formatAnalysis(analysis);
    activeRisk = { level: analysis.riskLevel, score: Math.round(analysis.riskScore) };
    input.value = report;
    errorKey = null;
    error.textContent = "";
    clearOutput();
    input.removeAttribute("aria-invalid");
    target.value = getSelectedLanguage() === "en" ? "hi" : getSelectedLanguage();
    setDirection(target, output, target.value);
    if (report.length > MAX_TRANSLATION_LENGTH) {
      showError("translationTooLong");
      input.setAttribute("aria-invalid", "true");
    }
    try {
      window.localStorage.setItem(TARGET_STORAGE_KEY, target.value);
    } catch {
      // Keep the selected target in this session.
    }
    document.getElementById("translate-analysis").scrollIntoView({
      behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth",
      block: "start"
    });
    input.focus({ preventScroll: true });
  });
}
