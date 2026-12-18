"""Versioned JSON endpoints for message and URL analysis."""

from uuid import uuid4

from flask import Blueprint, current_app, jsonify, request
from werkzeug.exceptions import BadRequest


api = Blueprint("api", __name__)
ALLOWED_CONTENT_TYPES = {"sms", "whatsapp", "email", "url"}
MAX_TEXT_LENGTH = 10_000


def _error(code: str, message: str, status: int):
    return jsonify(error={"code": code, "message": message}), status


@api.get("/health")
def health():
    """Return a lightweight service liveness response."""
    return jsonify(status="ok")


@api.post("/api/v1/analyze")
def analyze():
    """Validate an analysis request and return explainable risk results."""
    if not request.is_json:
        return _error(
            "invalid_content_type",
            "Send the request as application/json.",
            400,
        )

    try:
        payload = request.get_json()
    except BadRequest:
        return _error("invalid_json", "The request body must contain valid JSON.", 400)

    if not isinstance(payload, dict):
        return _error("invalid_payload", "The JSON body must be an object.", 400)

    content_type = payload.get("content_type")
    if (
        not isinstance(content_type, str)
        or content_type.strip().lower() not in ALLOWED_CONTENT_TYPES
    ):
        return _error(
            "invalid_content_type",
            "content_type must be sms, whatsapp, email, or url.",
            400,
        )

    text = payload.get("text")
    if not isinstance(text, str):
        return _error("invalid_text", "text must be a string.", 400)

    text = text.strip()
    if not text:
        return _error("empty_text", "text must not be empty.", 400)
    if len(text) > MAX_TEXT_LENGTH:
        return _error(
            "input_too_large",
            f"text must be {MAX_TEXT_LENGTH} characters or fewer.",
            413,
        )

    result = current_app.extensions["scam_analyzer"].analyze(
        content_type.strip().lower(),
        text,
    )
    result["request_id"] = str(uuid4())
    return jsonify(result)
