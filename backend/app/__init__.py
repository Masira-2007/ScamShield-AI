"""Flask application factory for ScamShield AI."""

import os

from flask import Flask, jsonify
from flask_cors import CORS
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

from .analyzer import ScamAnalyzer
from .api import api
from .models.risk_classifier import RiskClassifier
from .routes.health_routes import health_routes
from .routes.message_routes import message_routes
from .routes.url_routes import url_routes
from .services.message_service import MessageService
from .services.url_service import URLService
from .utils.validators import RequestValidationError


def _parse_origins(value: str | list[str]) -> str | list[str]:
    if isinstance(value, list):
        return value
    if value.strip() == "*":
        return "*"
    return [origin.strip() for origin in value.split(",") if origin.strip()]


def create_app(test_config: dict | None = None) -> Flask:
    """Create the Flask API with configurable CORS and optional trusted model."""
    try:
        max_content_length = int(
            os.environ.get("SCAMSHIELD_MAX_CONTENT_LENGTH", "65536")
        )
    except ValueError as error:
        raise RuntimeError("SCAMSHIELD_MAX_CONTENT_LENGTH must be an integer.") from error
    if max_content_length < 1:
        raise RuntimeError("SCAMSHIELD_MAX_CONTENT_LENGTH must be positive.")

    app = Flask(__name__)
    app.config.from_mapping(
        MAX_CONTENT_LENGTH=max_content_length,
        CORS_ORIGINS=os.environ.get(
            "SCAMSHIELD_ALLOWED_ORIGINS",
            "http://localhost:3000,http://127.0.0.1:3000,"
            "http://localhost:5173,http://127.0.0.1:5173",
        ),
        MODEL_PATH=os.environ.get("SCAMSHIELD_MODEL_PATH") or None,
    )
    if test_config:
        app.config.update(test_config)

    origins = _parse_origins(app.config["CORS_ORIGINS"])
    CORS(
        app,
        resources={
            r"/api/*": {"origins": origins},
            r"/health": {"origins": origins},
        },
        supports_credentials=False,
    )

    classifier = RiskClassifier(app.config.get("MODEL_PATH"))
    message_service = MessageService(classifier)
    url_service = URLService()
    app.extensions["risk_classifier"] = classifier
    app.extensions["message_service"] = message_service
    app.extensions["url_service"] = url_service
    app.extensions["scam_analyzer"] = ScamAnalyzer(message_service, url_service)

    app.register_blueprint(health_routes)
    app.register_blueprint(message_routes)
    app.register_blueprint(url_routes)
    app.register_blueprint(api)

    @app.errorhandler(RequestValidationError)
    def handle_validation_error(error: RequestValidationError):
        return (
            jsonify(
                success=False,
                error={"code": error.code, "message": error.message},
            ),
            error.status,
        )

    @app.errorhandler(RequestEntityTooLarge)
    def handle_oversized_request(_error: RequestEntityTooLarge):
        return (
            jsonify(
                success=False,
                error={
                    "code": "request_too_large",
                    "message": "The request body exceeds the allowed size.",
                },
            ),
            413,
        )

    @app.errorhandler(HTTPException)
    def handle_http_error(error: HTTPException):
        status = error.code or 500
        messages = {
            404: ("not_found", "The requested endpoint was not found."),
            405: ("method_not_allowed", "The HTTP method is not supported here."),
        }
        code, message = messages.get(
            status,
            ("http_error", "The request could not be processed."),
        )
        return jsonify(success=False, error={"code": code, "message": message}), status

    @app.errorhandler(Exception)
    def handle_unexpected_error(error: Exception):
        # Log only the exception type; never include a submitted message or URL.
        app.logger.error("Unhandled backend error: %s", type(error).__name__)
        return (
            jsonify(
                success=False,
                error={
                    "code": "internal_error",
                    "message": "The analysis could not be completed.",
                },
            ),
            500,
        )

    return app
