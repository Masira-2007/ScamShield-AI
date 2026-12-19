"""Vision-language screenshot analysis endpoint."""

from uuid import uuid4

from flask import Blueprint, current_app, jsonify, request

from ..utils.validators import RequestValidationError, requested_language


screenshot_routes = Blueprint("screenshot_routes", __name__)


@screenshot_routes.post("/api/analyze/screenshot")
def analyze_screenshot():
    upload = request.files.get("file")
    if upload is None:
        raise RequestValidationError(
            "missing_file", "Attach an image in the multipart field named file."
        )
    language = requested_language(request.form)
    result = current_app.extensions["screenshot_vlm_service"].analyze(upload, language)
    result["requestId"] = str(uuid4())
    return jsonify(result)
