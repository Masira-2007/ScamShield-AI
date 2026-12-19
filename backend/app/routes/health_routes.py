"""Service health endpoint."""

from importlib.util import find_spec

from flask import Blueprint, current_app, jsonify


health_routes = Blueprint("health_routes", __name__)


@health_routes.get("/api/health")
@health_routes.get("/health")
def health():
    provider = current_app.extensions.get("ai_provider")
    provider_configured = bool(getattr(provider, "is_configured", False))
    provider_issue = (
        "provider_credits_exhausted"
        if bool(getattr(provider, "credits_exhausted", False))
        else None
    )
    provider_enabled = provider_configured and provider_issue is None
    pillow_enabled = find_spec("PIL") is not None
    return jsonify(
        success=True,
        status="ok",
        capabilities={
            "aiMessageAnalysis": provider_enabled,
            "aiTranslation": provider_enabled,
            "aiProviderIssue": provider_issue,
            "screenshotVLMEndpoint": True,
            "screenshotVLM": provider_enabled and pillow_enabled,
            "screenshotImageValidation": pillow_enabled,
            "screenshotMaxBytes": current_app.config["MAX_SCREENSHOT_BYTES"],
        },
    )
