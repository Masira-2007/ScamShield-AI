"""Offline contract tests for the secure Gemini API adapter."""

import base64
import json
import logging
import sys
from io import BytesIO
from pathlib import Path
from urllib.error import HTTPError
from io import BytesIO

import pytest
from werkzeug.datastructures import FileStorage

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from app import create_ai_provider_from_environment  # noqa: E402
from app.models.risk_classifier import RiskClassifier  # noqa: E402
from app.services.gemini_provider import GeminiGenerateContentProvider  # noqa: E402
from app.services.message_service import MessageService  # noqa: E402
from app.services.openai_provider import AIProviderError  # noqa: E402
from app.services.vlm_service import ScreenshotVLMService  # noqa: E402


def assessment(**overrides):
    value = {
        "riskScore": 72,
        "riskLevel": "HIGH",
        "summary": "The content contains suspicious pressure tactics.",
        "reasons": ["Urgency is used to pressure the reader."],
        "suspiciousPhrases": ["pay now"],
        "warningSigns": [{"code": "pressure", "severity": "HIGH", "message": "Creates urgency."}],
        "recommendations": ["Verify through a known official channel."],
        "visualContext": "",
        "suspiciousIndicators": [],
        "inconsistencies": [],
        "possibleEditingIndicators": [],
        "scamPatterns": [],
        "uncertainty": "moderate",
        "uncertaintyReasons": ["The sender cannot be verified from this content."],
    }
    value.update(overrides)
    return value


class FakeResponse:
    status = 200

    def __init__(self, value):
        self.body = json.dumps(value).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit):
        return self.body


def provider_for(result, captured=None):
    response = {"candidates": [{
        "finishReason": "STOP",
        "content": {"parts": [{"text": json.dumps(result)}]},
    }]}

    def opener(request, timeout):
        if captured is not None:
            captured["request"] = request
            captured["timeout"] = timeout
        return FakeResponse(response)

    return GeminiGenerateContentProvider("test-only-key", opener=opener)


def test_environment_factory_prefers_gemini_without_logging_or_exposing_key(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-only-key")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    provider = create_ai_provider_from_environment()

    assert isinstance(provider, GeminiGenerateContentProvider)
    assert provider.is_configured is True
    assert provider.provider_name == "gemini"


def test_gemini_key_is_sent_only_in_private_header_with_structured_request(monkeypatch):
    captured = {}
    monkeypatch.setenv("GEMINI_API_KEY", "test-only-key")
    monkeypatch.setenv("SCAMSHIELD_GEMINI_MODEL", "gemini-test-model")
    provider = GeminiGenerateContentProvider.from_environment(opener=lambda request, timeout: (
        captured.update(request=request, timeout=timeout) or FakeResponse({"candidates": [{
            "finishReason": "STOP",
            "content": {"parts": [{"text": json.dumps(assessment())}]},
        }]})
    ))

    result = provider.analyze_message("untrusted message", "en")
    request = captured["request"]
    headers = {name.lower(): value for name, value in request.header_items()}
    body = json.loads(request.data)

    assert result["riskLevel"] == "HIGH"
    assert request.full_url == GeminiGenerateContentProvider.ENDPOINT.format(model="gemini-test-model")
    assert "test-only-key" not in request.full_url
    assert headers["x-goog-api-key"] == "test-only-key"
    assert body["generationConfig"]["responseMimeType"] == "application/json"
    assert body["generationConfig"]["responseJsonSchema"]["required"]
    assert body["contents"][0]["parts"][0]["text"].endswith("untrusted message")
    assert captured["timeout"] == 35


def test_gemini_image_request_contains_uploaded_image_bytes():
    captured = {}
    image_bytes = b"actual-image-content"
    result = provider_for(assessment(visualContext="A payment notice is visible."), captured)
    result.analyze_image(image_bytes, "image/png", "en")

    image_part = json.loads(captured["request"].data)["contents"][0]["parts"][1]
    assert image_part["inlineData"]["mimeType"] == "image/png"
    assert image_part["inlineData"]["data"] == base64.b64encode(image_bytes).decode("ascii")


def test_gemini_translation_returns_only_validated_translation():
    provider = provider_for({"translatedText": "સત્તાવાર માધ્યમથી ચકાસો."})

    assert provider.translate_text("Verify through an official channel.", "gu") == "સત્તાવાર માધ્યમથી ચકાસો."
    assert provider_for({}).translate_text("Keep this English text.", "en") == "Keep this English text."


def test_gemini_message_result_is_identified_as_gemini_assisted():
    class Provider:
        is_configured = True
        provider_name = "gemini"

        @staticmethod
        def analyze_message(_message, _language):
            return assessment()

    service = MessageService(RiskClassifier(None), ai_provider=Provider())
    result = service.analyze("Urgent: pay now to verify the account.", "en")

    assert result["analysisMethod"] == "ai_assisted_gemini"
    assert "gemini_generate_content" in result["analysisComponents"]


def test_gemini_screenshot_result_is_identified_as_vision_language_analysis():
    class Provider:
        is_configured = True
        provider_name = "gemini"

        @staticmethod
        def analyze_image(_image_bytes, _mime_type, _language):
            return assessment(visualContext="A payment notice is visible.")

    service = ScreenshotVLMService(
        Provider(),
        image_validator=lambda _upload: (b"verified-image-bytes", "image/png"),
    )
    upload = FileStorage(stream=BytesIO(b"image"), filename="notice.png", content_type="image/png")

    result = service.analyze(upload, "en")

    assert result["analysisMethod"] == "gemini_vlm"
    assert result["visualContext"] == "A payment notice is visible."


def test_gemini_provider_failure_logs_safe_metadata_only(caplog):
    secret = "test-only-key"
    private_message = "private provider message"
    body = json.dumps({"error": {"status": "API_KEY_INVALID", "message": private_message}}).encode()

    def opener(_request, timeout):
        raise HTTPError(
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-test:generateContent",
            400,
            "provider rejection",
            {},
            BytesIO(body),
        )

    provider = GeminiGenerateContentProvider(secret, opener=opener)
    with caplog.at_level(logging.WARNING, logger="app.services.gemini_provider"):
        with pytest.raises(AIProviderError) as caught:
            provider.analyze_message("private user content", "en")

    assert caught.value.failure_code == "provider_auth_failed"
    assert "http_status=400" in caplog.text
    assert "provider_error_code=API_KEY_INVALID" in caplog.text
    assert "exception_type=HTTPError" in caplog.text
    assert secret not in caplog.text
    assert private_message not in caplog.text
    assert "private user content" not in caplog.text
    assert "x-goog-api-key" not in caplog.text


@pytest.mark.parametrize(
    ("status", "provider_code", "expected"),
    [
        (401, "UNAUTHENTICATED", "provider_auth_failed"),
        (404, "NOT_FOUND", "provider_model_unavailable"),
        (429, "RESOURCE_EXHAUSTED", "provider_rate_limited"),
        (504, "DEADLINE_EXCEEDED", "provider_timeout"),
        (500, "INTERNAL", "provider_unavailable"),
    ],
)
def test_gemini_http_failures_are_safely_classified(status, provider_code, expected):
    body = json.dumps({"error": {"status": provider_code, "message": "private detail"}}).encode()

    def opener(_request, timeout):
        raise HTTPError(
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-test:generateContent",
            status,
            "provider rejection",
            {},
            BytesIO(body),
        )

    with pytest.raises(AIProviderError) as caught:
        GeminiGenerateContentProvider("test-only-key", opener=opener).analyze_message("text", "en")

    assert caught.value.failure_code == expected
    assert caught.value.http_status == status

