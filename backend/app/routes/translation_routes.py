"""Explicit on-demand translation API for English analysis text."""

from uuid import uuid4

from flask import Blueprint, current_app, jsonify

from ..utils.validators import read_json_object, requested_language, required_text


translation_routes = Blueprint("translation_routes", __name__)
MAX_TRANSLATION_LENGTH = 10_000


@translation_routes.post("/api/translate")
def translate_analysis():
    payload = read_json_object()
    text = required_text(
        payload,
        "text",
        MAX_TRANSLATION_LENGTH,
        preserve_whitespace=True,
    )
    target_language = requested_language(payload, "targetLanguage", required=True)
    result = current_app.extensions["translation_service"].translate(text, target_language)
    return jsonify(success=True, **result, requestId=str(uuid4()))
