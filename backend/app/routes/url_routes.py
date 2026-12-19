"""Phishing URL analysis endpoint."""

from uuid import uuid4

from flask import Blueprint, current_app, jsonify

from ..utils.validators import read_json_object, requested_language, required_text


url_routes = Blueprint("url_routes", __name__)
MAX_URL_LENGTH = 4_096


@url_routes.post("/api/analyze/url")
def analyze_url():
    payload = read_json_object()
    url = required_text(payload, "url", MAX_URL_LENGTH, preserve_whitespace=True)
    language = requested_language(payload)

    result = current_app.extensions["url_service"].analyze(url, language)
    result["requestId"] = str(uuid4())
    return jsonify(result)
