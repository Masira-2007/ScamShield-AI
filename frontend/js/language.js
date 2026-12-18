export const SUPPORTED_LANGUAGES = Object.freeze([
  { value: "en", label: "English" },
  { value: "hi", label: "हिंदी" }
]);

export function getSupportedLanguage(value) {
  return SUPPORTED_LANGUAGES.some((language) => language.value === value) ? value : "en";
}
