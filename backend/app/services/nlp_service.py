"""Language-safe text normalization used by rule and optional ML services."""

import re
import unicodedata


ZERO_WIDTH = re.compile(r"[\u200b-\u200f\ufeff]")
WORD_PATTERN = re.compile(r"[a-z0-9]+|[\u0900-\u097f]+", re.IGNORECASE)


def normalize_text(text: str) -> str:
    """Normalize compatibility characters, invisible marks, and whitespace."""
    normalized = unicodedata.normalize("NFKC", text)
    normalized = ZERO_WIDTH.sub("", normalized)
    return " ".join(normalized.split()).casefold()


def tokenize(text: str) -> list[str]:
    """Return English alphanumeric and Devanagari tokens."""
    return WORD_PATTERN.findall(normalize_text(text))
