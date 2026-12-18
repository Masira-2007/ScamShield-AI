"""Flask application factory for ScamShield AI."""

from flask import Flask, jsonify
from flask_cors import CORS
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

from .api import api
from .analyzer import ScamAnalyzer


def create_app(test_config: dict | None = None) -> Flask:
    """Create the API app and its in-memory text classifier."""
    app = Flask(__name__)
    app.config.from_mapping(MAX_CONTENT_LENGTH=64 * 1024)
    if test_config:
        app.config.update(test_config)

    CORS(app, resources={r"/health": {"origins": "*"}, r"/api/*": {"origins": "*"}})
    app.extensions["scam_analyzer"] = ScamAnalyzer()
    app.register_blueprint(api)

    @app.errorhandler(RequestEntityTooLarge)
    def handle_oversized_request(_error: RequestEntityTooLarge):
        return (
            jsonify(
                error={
                    "code": "input_too_large",
                    "message": "The request body exceeds the allowed size.",
                }
            ),
            413,
        )

    @app.errorhandler(HTTPException)
    def handle_http_error(error: HTTPException):
        status = error.code or 500
        codes = {
            400: "invalid_request",
            404: "not_found",
            405: "method_not_allowed",
        }
        message = (
            error.description
            if status < 500
            else "The request could not be processed."
        )
        return (
            jsonify(
                error={
                    "code": codes.get(status, "request_error"),
                    "message": message,
                }
            ),
            status,
        )

    return app
