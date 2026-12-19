/** Supported interface and analysis languages with shared display metadata. */

export const LANGUAGE_NAMES = Object.freeze({
  en: "English",
  hi: "हिन्दी",
  gu: "ગુજરાતી",
  bn: "বাংলা",
  mr: "मराठी",
  te: "తెలుగు",
  ta: "தமிழ்",
  ur: "اردو",
  kn: "ಕನ್ನಡ",
  ml: "മലയാളം",
});

export const SUPPORTED_LANGUAGE_CODES = new Set(Object.keys(LANGUAGE_NAMES));
export const RTL_LANGUAGES = new Set(["ur"]);

export function localizedText(messages, language) {
  return Object.hasOwn(messages, language) ? messages[language] : messages.en;
}
