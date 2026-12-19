"""Flask application factory for ScamShield AI."""

import os
from functools import partial
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, jsonify
from flask_cors import CORS
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

# Load local backend configuration before importing app services or initializing
# providers. Existing process/deployment environment variables take precedence.
load_dotenv(dotenv_path=Path(__file__).resolve().parents[1] / ".env", override=False)

from .analyzer import ScamAnalyzer
from .api import api
from .models.risk_classifier import RiskClassifier
from .routes.health_routes import health_routes
from .routes.message_routes import message_routes
from .routes.screenshot_routes import screenshot_routes
from .routes.translation_routes import translation_routes
from .routes.url_routes import url_routes
from .services.gemini_provider import GeminiGenerateContentProvider
from .services.message_service import MessageService
from .services.openai_provider import OpenAIResponsesProvider
from .services.url_service import URLService
from .services.vlm_service import ScreenshotVLMService, validate_screenshot_upload
from .services.translation_service import TranslationService
from .utils.validators import RequestValidationError


def create_ai_provider_from_environment():
    """Prefer Gemini when configured; retain OpenAI as a deployment fallback."""
    gemini_provider = GeminiGenerateContentProvider.from_environment()
    if gemini_provider.is_configured:
        return gemini_provider
    return OpenAIResponsesProvider.from_environment()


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
            os.environ.get("SCAMSHIELD_MAX_CONTENT_LENGTH", "4500000")
        )
    except ValueError as error:
        raise RuntimeError("SCAMSHIELD_MAX_CONTENT_LENGTH must be an integer.") from error
    if max_content_length < 1:
        raise RuntimeError("SCAMSHIELD_MAX_CONTENT_LENGTH must be positive.")
    try:
        screenshot_max_bytes = int(
            os.environ.get("SCAMSHIELD_SCREENSHOT_MAX_BYTES", "4200000")
        )
    except ValueError as error:
        raise RuntimeError("SCAMSHIELD_SCREENSHOT_MAX_BYTES must be an integer.") from error
    if not 1 <= screenshot_max_bytes <= 4_300_000:
        raise RuntimeError(
            "SCAMSHIELD_SCREENSHOT_MAX_BYTES must be between 1 and 4300000."
        )
    if max_content_length < screenshot_max_bytes + 100_000:
        raise RuntimeError(
            "SCAMSHIELD_MAX_CONTENT_LENGTH must allow the screenshot size plus multipart overhead."
        )

    app = Flask(__name__)
    app.config.from_mapping(
        MAX_CONTENT_LENGTH=max_content_length,
        MAX_SCREENSHOT_BYTES=screenshot_max_bytes,
        CORS_ORIGINS=os.environ.get(
            "SCAMSHIELD_ALLOWED_ORIGINS",
            "https://scamshield-ai-web.vercel.app,"
            "http://localhost:3000,http://127.0.0.1:3000,"
            "http://localhost:5173,http://127.0.0.1:5173,"
            "http://localhost:5500,http://127.0.0.1:5500",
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
    provider = app.config.get("AI_PROVIDER_CLIENT")
    if provider is None:
        provider = create_ai_provider_from_environment()
    message_service = MessageService(classifier, ai_provider=provider)
    url_service = URLService()
    screenshot_vlm_service = ScreenshotVLMService(
        provider,
        image_validator=app.config.get("SCREENSHOT_IMAGE_VALIDATOR")
        or partial(
            validate_screenshot_upload,
            max_bytes=app.config["MAX_SCREENSHOT_BYTES"],
        ),
    )
    translation_service = TranslationService(provider)
    app.extensions["risk_classifier"] = classifier
    app.extensions["ai_provider"] = provider
    app.extensions["message_service"] = message_service
    app.extensions["url_service"] = url_service
    app.extensions["screenshot_vlm_service"] = screenshot_vlm_service
    app.extensions["translation_service"] = translation_service
    app.extensions["scam_analyzer"] = ScamAnalyzer(message_service, url_service)

    app.register_blueprint(health_routes)
    app.register_blueprint(message_routes)
    app.register_blueprint(screenshot_routes)
    app.register_blueprint(translation_routes)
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
