"""Language-safe text normalization used by rule and optional ML services."""

import re
import unicodedata


ZERO_WIDTH = re.compile(r"[\u200b-\u200f\ufeff]")
WORD_PATTERN = re.compile(
    r"[a-z0-9]+|[\u0600-\u06ff]+|[\u0900-\u097f]+|[\u0980-\u09ff]+|"
    r"[\u0a80-\u0aff]+|[\u0b80-\u0bff]+|[\u0c00-\u0c7f]+|"
    r"[\u0c80-\u0cff]+|[\u0d00-\u0d7f]+",
    re.IGNORECASE,
)


def normalize_text(text: str) -> str:
    """Normalize compatibility characters, invisible marks, and whitespace."""
    normalized = unicodedata.normalize("NFKC", text)
    normalized = ZERO_WIDTH.sub("", normalized)
    return " ".join(normalized.split()).casefold()


def tokenize(text: str) -> list[str]:
    """Return English and tokens from the supported Indic and Urdu scripts."""
    return WORD_PATTERN.findall(normalize_text(text))
