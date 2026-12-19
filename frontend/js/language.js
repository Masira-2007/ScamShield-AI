import { hasCompleteTranslation, translate } from "./translations.js";

export const SUPPORTED_LANGUAGES = Object.freeze([
  { value: "en", label: "English", direction: "ltr" },
  { value: "hi", label: "हिन्दी", direction: "ltr" },
  { value: "gu", label: "ગુજરાતી", direction: "ltr" },
  { value: "bn", label: "বাংলা", direction: "ltr" },
  { value: "mr", label: "मराठी", direction: "ltr" },
  { value: "te", label: "తెలుగు", direction: "ltr" },
  { value: "ta", label: "தமிழ்", direction: "ltr" },
  { value: "ur", label: "اردو", direction: "rtl" },
  { value: "kn", label: "ಕನ್ನಡ", direction: "ltr" },
  { value: "ml", label: "മലയാളം", direction: "ltr" }
]);

const LANGUAGE_STORAGE_KEY = "scamshield-language";
const SUPPORTED_CODES = new Set(SUPPORTED_LANGUAGES.map((language) => language.value));
let selectedLanguage = "en";

export function getSupportedLanguage(value) {
  return SUPPORTED_CODES.has(value) ? value : "en";
}

export function getSelectedLanguage() {
  return selectedLanguage;
}

export function getLanguageDirection(language) {
  return SUPPORTED_LANGUAGES.find((item) => item.value === getSupportedLanguage(language)).direction;
}

export function t(key) {
  return translate(key, selectedLanguage);
}

function applyLanguage(language) {
  selectedLanguage = getSupportedLanguage(language);
  document.documentElement.lang = selectedLanguage;
  document.documentElement.dir = getLanguageDirection(selectedLanguage);
  document.title = translate("pageTitle", selectedLanguage);
  const description = document.querySelector('meta[name="description"]');
  if (description) description.content = translate("metaDescription", selectedLanguage);

  for (const element of document.querySelectorAll("[data-i18n]")) {
    const key = element.dataset.i18n;
    element.textContent = translate(key, selectedLanguage);
  }
  for (const element of document.querySelectorAll("[data-i18n-placeholder]")) {
    element.setAttribute("placeholder", translate(element.dataset.i18nPlaceholder, selectedLanguage));
  }
  for (const element of document.querySelectorAll("[data-i18n-aria-label]")) {
    element.setAttribute("aria-label", translate(element.dataset.i18nAriaLabel, selectedLanguage));
  }
  for (const element of document.querySelectorAll("[data-i18n-alt]")) {
    element.setAttribute("alt", translate(element.dataset.i18nAlt, selectedLanguage));
  }
  for (const element of document.querySelectorAll("[data-i18n-content]")) {
    element.setAttribute("content", translate(element.dataset.i18nContent, selectedLanguage));
  }
  for (const element of document.querySelectorAll("[data-i18n-value]")) {
    element.value = translate(element.dataset.i18nValue, selectedLanguage);
  }
  for (const element of document.querySelectorAll("[data-i18n-title]")) {
    element.textContent = translate(element.dataset.i18nTitle, selectedLanguage);
  }

  const selector = document.getElementById("language-selector");
  if (selector) selector.value = selectedLanguage;
}

export function initializeLanguage() {
  let storedLanguage = "en";
  try {
    storedLanguage = getSupportedLanguage(window.localStorage.getItem(LANGUAGE_STORAGE_KEY));
  } catch {
    // The selector still works when browser storage is disabled.
  }

  applyLanguage(storedLanguage);
  const selector = document.getElementById("language-selector");
  selector?.addEventListener("change", () => {
    const nextLanguage = getSupportedLanguage(selector.value);
    applyLanguage(nextLanguage);
    try {
      window.localStorage.setItem(LANGUAGE_STORAGE_KEY, nextLanguage);
    } catch {
      // Keep the current selection in memory if browser storage is unavailable.
    }
    window.dispatchEvent(new CustomEvent("scamshield:language-changed", { detail: { language: nextLanguage } }));
  });
}

export function translationCoverage(language) {
  return hasCompleteTranslation(language);
}
