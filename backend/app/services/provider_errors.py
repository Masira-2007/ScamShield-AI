"""Translate sanitized provider failure categories into stable API errors."""

from ..utils.validators import RequestValidationError
from .openai_provider import AIProviderError


_FAILURES = {
    "provider_auth_failed": (
        502,
        "The AI provider rejected its configured credentials. Check the backend provider configuration.",
    ),
    "provider_credits_exhausted": (
        429,
        "Live AI is unavailable because the provider account has no available API credits.",
    ),
    "provider_rate_limited": (
        429,
        "The AI provider is rate limiting requests. Try again later; requests are not retried automatically.",
    ),
    "provider_model_unavailable": (
        502,
        "The configured AI model is unavailable to this provider account.",
    ),
    "provider_timeout": (
        504,
        "The AI provider did not respond before the request timed out.",
    ),
    "provider_network_error": (
        503,
        "The AI provider could not be reached. Check backend network connectivity.",
    ),
    "provider_invalid_response": (
        502,
        "The AI provider returned an invalid response.",
    ),
    "provider_unavailable": (
        502,
        "The AI provider could not complete this request.",
    ),
}


def provider_request_error(error: AIProviderError) -> RequestValidationError:
    """Return a controlled JSON API error without exposing provider details."""
    code = error.failure_code if error.failure_code in _FAILURES else "provider_unavailable"
    status, message = _FAILURES[code]
    return RequestValidationError(code, message, status)
