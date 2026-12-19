"""On-demand English-to-supported-language translation via the configured AI provider."""

from ..utils.languages import SUPPORTED_LANGUAGE_CODES
from ..utils.validators import RequestValidationError
from .openai_provider import AIProviderError
from .provider_errors import provider_request_error


MAX_TRANSLATION_LENGTH = 10_000


class TranslationService:
    def __init__(self, provider) -> None:
        self.provider = provider

    def translate(self, text: str, target_language: str) -> dict[str, str]:
        if not isinstance(text, str) or not text.strip():
            raise RequestValidationError("empty_field", "text must not be empty.")
        if len(text) > MAX_TRANSLATION_LENGTH:
            raise RequestValidationError(
                "input_too_large",
                f"text must be {MAX_TRANSLATION_LENGTH} characters or fewer.",
                413,
            )
        if target_language not in SUPPORTED_LANGUAGE_CODES:
            raise RequestValidationError("unsupported_language", "Choose a supported target language.")

        # English is already the requested source language; returning it unchanged is truthful.
        if target_language == "en":
            return {"sourceLanguage": "en", "targetLanguage": "en", "translatedText": text}

        if not getattr(self.provider, "is_configured", False):
            raise RequestValidationError(
                "translation_not_configured",
                "AI translation is not configured on the backend.",
                503,
            )
        try:
            translated = self.provider.translate_text(text, target_language)
        except AIProviderError as error:
            raise provider_request_error(error) from error
        if not isinstance(translated, str) or not translated.strip():
            raise RequestValidationError(
                "provider_unavailable",
                "The translation provider returned no usable translation.",
                502,
            )
        return {
            "sourceLanguage": "en",
            "targetLanguage": target_language,
            "translatedText": translated,
        }
