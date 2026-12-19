"""Supported interface and analysis languages with shared display metadata."""

LANGUAGE_NAMES = {
    "en": "English",
    "hi": "हिन्दी",
    "gu": "ગુજરાતી",
    "bn": "বাংলা",
    "mr": "मराठी",
    "te": "తెలుగు",
    "ta": "தமிழ்",
    "ur": "اردو",
    "kn": "ಕನ್ನಡ",
    "ml": "മലയാളം",
}

SUPPORTED_LANGUAGE_CODES = frozenset(LANGUAGE_NAMES)
RTL_LANGUAGES = frozenset({"ur"})


def localized_text(messages: dict[str, str], language: str) -> str:
    """Return a known translation, with English as the safe fallback."""
    return messages.get(language, messages["en"])
