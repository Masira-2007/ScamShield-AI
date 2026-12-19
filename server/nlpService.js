/** Language-safe text normalization used by local rule analysis. */

const ZERO_WIDTH = /[\u200b-\u200f\ufeff]/g;
const WORD_PATTERN =
  /[a-z0-9]+|[\u0600-\u06ff]+|[\u0900-\u097f]+|[\u0980-\u09ff]+|[\u0a80-\u0aff]+|[\u0b80-\u0bff]+|[\u0c00-\u0c7f]+|[\u0c80-\u0cff]+|[\u0d00-\u0d7f]+/gi;

export function normalizeText(text) {
  return text
    .normalize("NFKC")
    .replace(ZERO_WIDTH, "")
    .trim()
    .replace(/\s+/g, " ")
    .toLowerCase();
}

export function tokenize(text) {
  return normalizeText(text).match(WORD_PATTERN) || [];
}
