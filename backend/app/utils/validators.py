"""JSON payload validation shared by the API route modules."""

from flask import request
from werkzeug.exceptions import BadRequest


class RequestValidationError(ValueError):
    """A safe, client-facing request error."""

    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def read_json_object() -> dict:
    if not request.is_json:
        raise RequestValidationError(
            "unsupported_media_type",
            "Send the request as application/json.",
            415,
        )

    try:
        payload = request.get_json()
    except BadRequest as error:
        raise RequestValidationError(
            "invalid_json", "The request body must contain valid JSON."
        ) from error

    if not isinstance(payload, dict):
        raise RequestValidationError(
            "invalid_payload", "The JSON body must be an object."
        )
    return payload


def required_text(payload: dict, field: str, max_length: int) -> str:
    if field not in payload:
        raise RequestValidationError(
            "missing_field", f"{field} is required."
        )

    value = payload[field]
    if not isinstance(value, str):
        raise RequestValidationError(
            "invalid_field", f"{field} must be a string."
        )

    value = value.strip()
    if not value:
        raise RequestValidationError(
            "empty_field", f"{field} must not be empty."
        )
    if len(value) > max_length:
        raise RequestValidationError(
            "input_too_large",
            f"{field} must be {max_length} characters or fewer.",
            413,
        )
    return value


def requested_language(payload: dict) -> str:
    value = payload.get("language", "en")
    if not isinstance(value, str):
        raise RequestValidationError(
            "invalid_language", "language must be en or hi."
        )

    language = value.strip().lower()
    if language not in {"en", "hi"}:
        raise RequestValidationError(
            "unsupported_language",
            "Supported languages are English (en) and Hindi (hi).",
        )
    return language
