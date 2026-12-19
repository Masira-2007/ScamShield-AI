"""Message analysis endpoint."""

from uuid import uuid4

from flask import Blueprint, current_app, jsonify

from ..utils.validators import read_json_object, requested_language, required_text


message_routes = Blueprint("message_routes", __name__)
MAX_MESSAGE_LENGTH = 10_000


@message_routes.post("/api/analyze/message")
def analyze_message():
    payload = read_json_object()
    message = required_text(payload, "message", MAX_MESSAGE_LENGTH, preserve_whitespace=True)
    language = requested_language(payload)

    result = current_app.extensions["message_service"].analyze(message, language)
    result["requestId"] = str(uuid4())
    return jsonify(result)
