"""Compatibility endpoint for clients using the initial hackathon contract."""

from uuid import uuid4

from flask import Blueprint, current_app, jsonify

from .utils.validators import (
    RequestValidationError,
    read_json_object,
    requested_language,
    required_text,
)


api = Blueprint("legacy_api", __name__)
ALLOWED_CONTENT_TYPES = {"sms", "whatsapp", "email", "url"}


@api.post("/api/v1/analyze")
def analyze():
    payload = read_json_object()
    content_type = payload.get("content_type")
    if not isinstance(content_type, str):
        raise RequestValidationError(
            "invalid_content_type",
            "content_type must be sms, whatsapp, email, or url.",
        )

    content_type = content_type.strip().lower()
    if content_type not in ALLOWED_CONTENT_TYPES:
        raise RequestValidationError(
            "invalid_content_type",
            "content_type must be sms, whatsapp, email, or url.",
        )

    text = required_text(payload, "text", 10_000)
    language = requested_language(payload)

    if content_type == "url":
        result = current_app.extensions["url_service"].analyze(text, language)
    else:
        result = current_app.extensions["message_service"].analyze(text, language)
    result["contentType"] = content_type
    result["requestId"] = str(uuid4())
    return jsonify(result)
