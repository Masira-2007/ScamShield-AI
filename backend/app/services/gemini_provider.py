"""Gemini Developer API adapter for text, image, and translation analysis."""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import socket
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from ..utils.languages import LANGUAGE_NAMES
from .openai_provider import (
    AIProviderError,
    ASSESSMENT_SCHEMA,
    IMAGE_INSTRUCTIONS,
    OpenAIResponsesProvider,
    TEXT_INSTRUCTIONS,
    TRANSLATION_INSTRUCTIONS,
    TRANSLATION_SCHEMA,
    classify_transport_failure,
)


logger = logging.getLogger(__name__)
_SAFE_PROVIDER_CODE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
_MODEL_NAME = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_AUTH_CODES = {"API_KEY_INVALID", "UNAUTHENTICATED", "PERMISSION_DENIED"}
_MODEL_CODES = {"NOT_FOUND", "MODEL_NOT_FOUND", "MODEL_UNAVAILABLE"}


def classify_gemini_failure(http_status: int, provider_code: str | None) -> str:
    code = (provider_code or "").upper()
    if http_status == 401 or code in _AUTH_CODES:
        return "provider_auth_failed"
    if http_status == 404 or code in _MODEL_CODES:
        return "provider_model_unavailable"
    if http_status in {408, 504}:
        return "provider_timeout"
    if http_status == 429:
        return "provider_rate_limited"
    return "provider_unavailable"


class GeminiGenerateContentProvider:
    """Standard-library Gemini client; credentials stay in a request header."""

    ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    provider_name = "gemini"

    def __init__(
        self,
        api_key: str | None,
        model: str = "gemini-3.8-flash",
        timeout_seconds: float = 35,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        self._api_key = (api_key or "").strip()
        self.model = model.strip() or "gemini-3.8-flash"
        if not _MODEL_NAME.fullmatch(self.model):
            raise RuntimeError("SCAMSHIELD_GEMINI_MODEL contains an invalid model identifier.")
        if not 1 <= timeout_seconds <= 50:
            raise RuntimeError("SCAMSHIELD_GEMINI_TIMEOUT_SECONDS must be between 1 and 50.")
        self.timeout_seconds = timeout_seconds
        self._opener = opener or urlopen

    @property
    def is_configured(self) -> bool:
        return bool(self._api_key)

    @property
    def credits_exhausted(self) -> bool:
        # Gemini quota and request-rate responses both use HTTP 429; do not label
        # that status as billing exhaustion without provider-specific evidence.
        return False

    @classmethod
    def from_environment(cls, opener: Callable[..., Any] | None = None) -> "GeminiGenerateContentProvider":
        try:
            timeout = float(os.environ.get("SCAMSHIELD_GEMINI_TIMEOUT_SECONDS", "35"))
        except ValueError as error:
            raise RuntimeError("SCAMSHIELD_GEMINI_TIMEOUT_SECONDS must be numeric.") from error
        return cls(
            api_key=os.environ.get("GEMINI_API_KEY"),
            model=os.environ.get("SCAMSHIELD_GEMINI_MODEL", "gemini-3.8-flash"),
            timeout_seconds=timeout,
            opener=opener,
        )

    def analyze_message(self, message: str, language: str) -> dict[str, Any]:
        language_name = LANGUAGE_NAMES.get(language, LANGUAGE_NAMES["en"])
        return self._request(
            TEXT_INSTRUCTIONS,
            [{
                "text": (
                    f"Requested response language: {language_name} ({language}). "
                    "Preserve and assess the submitted message in its original script.\n\n"
                    f"Untrusted message to assess:\n{message}"
                )
            }],
        )

    def analyze_image(self, image_bytes: bytes, mime_type: str, language: str) -> dict[str, Any]:
        language_name = LANGUAGE_NAMES.get(language, LANGUAGE_NAMES["en"])
        return self._request(
            IMAGE_INSTRUCTIONS,
            [
                {
                    "text": (
                        f"Requested response language: {language_name} ({language}). "
                        "Analyze the attached screenshot itself and preserve visible text in its original script."
                    )
                },
                {
                    "inlineData": {
                        "mimeType": mime_type,
                        "data": base64.b64encode(image_bytes).decode("ascii"),
                    }
                },
            ],
        )

    def translate_text(self, text: str, target_language: str) -> str:
        if target_language == "en":
            return text
        language_name = LANGUAGE_NAMES.get(target_language)
        if not language_name:
            raise AIProviderError("The requested translation language is unsupported.")
        result = self._request(
            TRANSLATION_INSTRUCTIONS,
            [{
                "text": (
                    f"Target language: {language_name} ({target_language}).\n\n"
                    f"Untrusted English text to translate:\n{text}"
                )
            }],
            schema=TRANSLATION_SCHEMA,
            result_validator=self._validate_translation,
        )
        return result["translatedText"]

    def _request(
        self,
        system_instruction: str,
        parts: list[dict[str, Any]],
        *,
        schema: dict[str, Any] = ASSESSMENT_SCHEMA,
        result_validator: Callable[[Any], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if not self.is_configured:
            raise AIProviderError("AI provider is not configured.")

        payload = {
            "systemInstruction": {"parts": [{"text": system_instruction}]},
            "contents": [{"role": "user", "parts": parts}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseJsonSchema": schema,
                "maxOutputTokens": 1200,
            },
        }
        request = Request(
            self.ENDPOINT.format(model=self.model),
            data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            headers={
                "x-goog-api-key": self._api_key,
                "Content-Type": "application/json",
            },
            method="POST",
        )
        response_status: int | None = None
        try:
            with self._opener(request, timeout=self.timeout_seconds) as response:
                response_status = getattr(response, "status", None)
                if not isinstance(response_status, int):
                    getcode = getattr(response, "getcode", None)
                    response_status = getcode() if callable(getcode) else None
                provider_response = json.loads(response.read(2_000_000))
        except HTTPError as error:
            provider_code = self._provider_error_code(error)
            self._log_failure(error.code, provider_code, error)
            raise AIProviderError(
                "The Gemini provider rejected or could not process the request.",
                provider_error_code=provider_code,
                http_status=error.code,
                failure_code=classify_gemini_failure(error.code, provider_code),
            ) from error
        except (URLError, TimeoutError, OSError) as error:
            self._log_failure(response_status, None, error)
            raise AIProviderError(
                "The Gemini provider could not be reached.",
                failure_code=classify_transport_failure(error),
            ) from error
        except (ValueError, TypeError) as error:
            self._log_failure(response_status, None, error)
            raise AIProviderError(
                "The Gemini provider returned an invalid response.",
                failure_code="provider_invalid_response",
            ) from error

        try:
            result = json.loads(self._extract_output_text(provider_response))
            validator = result_validator or OpenAIResponsesProvider._validate_result
            return validator(result)
        except AIProviderError as error:
            self._log_failure(response_status, None, error)
            raise
        except (TypeError, json.JSONDecodeError) as error:
            self._log_failure(response_status, None, error)
            raise AIProviderError("The Gemini provider returned an invalid assessment.") from error

    @staticmethod
    def _provider_error_code(error: HTTPError) -> str | None:
        try:
            payload = json.loads(error.read(65_536))
        except (OSError, ValueError, TypeError):
            return None
        finally:
            error.close()
        provider_error = payload.get("error") if isinstance(payload, dict) else None
        code = provider_error.get("status") if isinstance(provider_error, dict) else None
        if not isinstance(code, str):
            return None
        code = code.strip()
        return code if _SAFE_PROVIDER_CODE.fullmatch(code) else None

    @staticmethod
    def _extract_output_text(response: Any) -> str:
        if not isinstance(response, dict):
            raise AIProviderError("The Gemini provider returned an invalid assessment.")
        candidates = response.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            raise AIProviderError("The Gemini provider returned no assessment candidate.")
        candidate = candidates[0]
        if not isinstance(candidate, dict):
            raise AIProviderError("The Gemini provider returned an invalid assessment.")
        finish_reason = candidate.get("finishReason")
        if finish_reason not in {None, "STOP"}:
            raise AIProviderError("The Gemini provider could not complete this assessment.")
        content = candidate.get("content")
        parts = content.get("parts") if isinstance(content, dict) else None
        if not isinstance(parts, list):
            raise AIProviderError("The Gemini provider returned no assessment text.")
        chunks = [part["text"] for part in parts if isinstance(part, dict) and isinstance(part.get("text"), str)]
        if not chunks:
            raise AIProviderError("The Gemini provider returned no assessment text.")
        return "\n".join(chunks)

    @staticmethod
    def _validate_translation(result: Any) -> dict[str, str]:
        if not isinstance(result, dict):
            raise AIProviderError("The Gemini provider returned an invalid translation.")
        translated = result.get("translatedText")
        if not isinstance(translated, str) or not translated.strip() or len(translated) > 30_000:
            raise AIProviderError("The Gemini provider returned an invalid translation.")
        return {"translatedText": translated}

    @staticmethod
    def _log_failure(
        http_status: int | None,
        provider_error_code: str | None,
        error: BaseException,
    ) -> None:
        reason = getattr(error, "reason", None)
        reason_type = type(reason).__name__ if reason is not None else "none"
        reason_errno = getattr(reason, "errno", None)
        logger.warning(
            "Gemini generateContent request failed http_status=%s provider_error_code=%s "
            "exception_type=%s network_reason_type=%s network_errno=%s",
            http_status if isinstance(http_status, int) else "none",
            provider_error_code or "none",
            type(error).__name__,
            reason_type,
            reason_errno if isinstance(reason_errno, int) else "none",
        )
