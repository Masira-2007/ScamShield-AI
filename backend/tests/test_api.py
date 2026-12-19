"""Endpoint and language coverage for the Flask API."""

import sys
from io import BytesIO
from pathlib import Path

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from app import create_app  # noqa: E402
from app.services.openai_provider import AIProviderError  # noqa: E402
from app.services.message_service import MessageService  # noqa: E402
from app.services.vlm_service import MAX_SCREENSHOT_BYTES, validate_screenshot_upload  # noqa: E402
from app.utils.validators import RequestValidationError  # noqa: E402
from app.utils.risk_scoring import risk_level  # noqa: E402


@pytest.fixture()
def client():
    app = create_app(
        {
            "TESTING": True,
            "CORS_ORIGINS": ["http://localhost:3000"],
            "MODEL_PATH": None,
            "AI_PROVIDER_CLIENT": type("DisabledProvider", (), {"is_configured": False})(),
        }
    )
    return app.test_client()


def test_health_endpoint(client):
    response = client.get("/api/health")

    assert response.status_code == 200
    body = response.get_json()
    assert body["success"] is True
    assert body["status"] == "ok"
    assert body["capabilities"]["aiMessageAnalysis"] is False
    assert body["capabilities"]["screenshotVLM"] is False
    assert isinstance(body["capabilities"]["screenshotImageValidation"], bool)
    assert body["capabilities"]["screenshotMaxBytes"] == client.application.config["MAX_SCREENSHOT_BYTES"]


def test_health_reports_known_credit_exhaustion_without_exposing_credentials():
    class CreditsExhaustedProvider:
        is_configured = True
        credits_exhausted = True

    app = create_app({
        "TESTING": True,
        "CORS_ORIGINS": ["http://localhost:3000"],
        "MODEL_PATH": None,
        "AI_PROVIDER_CLIENT": CreditsExhaustedProvider(),
    })
    body = app.test_client().get("/api/health").get_json()

    assert body["capabilities"]["aiMessageAnalysis"] is False
    assert body["capabilities"]["aiTranslation"] is False
    assert body["capabilities"]["screenshotVLM"] is False
    assert body["capabilities"]["aiProviderIssue"] == "provider_credits_exhausted"


def test_screenshot_upload_limit_is_configurable(monkeypatch):
    monkeypatch.setenv("SCAMSHIELD_SCREENSHOT_MAX_BYTES", "4250000")
    monkeypatch.setenv("SCAMSHIELD_MAX_CONTENT_LENGTH", "4500000")
    app = create_app({"TESTING": True, "AI_PROVIDER_CLIENT": type("Disabled", (), {"is_configured": False})()})

    assert app.config["MAX_SCREENSHOT_BYTES"] == 4_250_000
    assert app.test_client().get("/api/health").get_json()["capabilities"]["screenshotMaxBytes"] == 4_250_000


def test_legacy_health_alias(client):
    body = client.get("/health").get_json()
    assert body["success"] is True
    assert body["status"] == "ok"


def test_message_success_response_matches_frontend_contract(client):
    response = client.post(
        "/api/analyze/message",
        json={
            "message": (
                "Urgent: your bank account is locked. Send your OTP and pay "
                "the verification fee using http://192.0.2.10/login?next=account"
            ),
            "language": "en",
        },
    )
    body = response.get_json()

    assert response.status_code == 200
    assert body["success"] is True
    assert body["requestId"]
    assert body["analysisMethod"] == "rule_based_baseline"
    assert body["riskLevel"] == "HIGH"
    assert body["riskScore"] >= 66
    assert body["language"] == "en"
    assert body["reasons"]
    assert body["suspiciousPhrases"]
    assert body["warningSigns"]
    assert body["recommendations"]


def test_normal_english_message_is_low_risk(client):
    response = client.post(
        "/api/analyze/message",
        json={"message": "Your appointment is confirmed for Thursday at 3 PM."},
    )

    body = response.get_json()
    assert response.status_code == 200
    assert body["riskLevel"] == "LOW"
    assert body["riskScore"] <= 30
    assert body["analysisMethod"] == "rule_based_baseline"


def test_message_with_multiple_indicators_is_medium_risk(client):
    response = client.post(
        "/api/analyze/message",
        json={"message": "Urgent: you have won a prize."},
    )

    body = response.get_json()
    assert response.status_code == 200
    assert body["riskLevel"] == "MEDIUM"
    assert 31 <= body["riskScore"] <= 65


@pytest.mark.parametrize(
    ("message", "expected_code"),
    [
        ("Please send your OTP to restore access.", "credential_request"),
        ("Send money to confirm the delivery.", "payment_request"),
        ("You have won a lottery prize.", "unexpected_prize"),
        ("Bank support says verify your account.", "impersonation"),
        ("Keep this confidential and do not tell anyone.", "social_engineering"),
    ],
)
def test_message_rules_explain_distinct_indicators(client, message, expected_code):
    response = client.post("/api/analyze/message", json={"message": message})

    assert response.status_code == 200
    assert expected_code in {
        warning["code"] for warning in response.get_json()["warningSigns"]
    }


def test_safe_otp_warning_is_not_flagged_as_a_credential_request(client):
    response = client.post(
        "/api/analyze/message",
        json={"message": "Never share your OTP with anyone, even if they claim to be support."},
    )

    body = response.get_json()
    assert body["riskLevel"] == "LOW"
    assert "credential_request" not in {
        warning["code"] for warning in body["warningSigns"]
    }


def test_hindi_message_is_analyzed_and_explained_in_hindi(client):
    response = client.post(
        "/api/analyze/message",
        json={
            "message": "बधाई! आपने इनाम जीता है। अपना ओटीपी तुरंत भेजें।",
            "language": "hi",
        },
    )

    body = response.get_json()
    assert response.status_code == 200
    assert body["language"] == "hi"
    assert body["riskLevel"] == "HIGH"
    assert any("ओटीपी" in reason or "इनाम" in reason for reason in body["reasons"])


def test_normal_hindi_message_is_low_risk(client):
    response = client.post(
        "/api/analyze/message",
        json={
            "message": "आपकी बैठक कल दोपहर तीन बजे निर्धारित है।",
            "language": "hi",
        },
    )

    body = response.get_json()
    assert response.status_code == 200
    assert body["riskLevel"] == "LOW"
    assert body["language"] == "hi"


@pytest.mark.parametrize(
    ("language", "message"),
    [
        ("en", "Please join the meeting tomorrow at 10 AM."),
        ("hi", "कल सुबह 10 बजे मिलते हैं।"),
        ("gu", "કાલે સવારે 10 વાગ્યે મળીશું."),
        ("bn", "আগামীকাল সকাল ১০টায় দেখা হবে।"),
        ("mr", "उद्या सकाळी १० वाजता भेटू."),
        ("te", "రేపు ఉదయం 10 గంటలకు కలుద్దాం."),
        ("ta", "நாளை காலை 10 மணிக்கு சந்திப்போம்."),
        ("ur", "کل صبح ۱۰ بجے ملاقات کرتے ہیں۔"),
        ("kn", "ನಾಳೆ ಬೆಳಿಗ್ಗೆ 10 ಗಂಟೆಗೆ ಭೇಟಿಯಾಗೋಣ."),
        ("ml", "നാളെ രാവിലെ 10 മണിക്ക് കാണാം."),
    ],
)
def test_ordinary_supported_language_message_is_not_flagged_only_for_its_script(client, language, message):
    body = client.post(
        "/api/analyze/message",
        json={"message": message, "language": language},
    ).get_json()

    assert body["riskLevel"] == "LOW"
    assert body["riskScore"] <= 30


@pytest.mark.parametrize(
    ("language", "message"),
    [
        ("en", "Urgent: send your OTP and password now."),
        ("hi", "तुरंत अपना OTP और पासवर्ड भेजें।"),
        ("gu", "તાત્કાલિક તમારો OTP અને પાસવર્ડ મોકલો."),
        ("bn", "জরুরি: আপনার OTP ও পাসওয়ার্ড পাঠান।"),
        ("mr", "तात्काळ तुमचा OTP आणि पासवर्ड पाठवा."),
        ("te", "అత్యవసరం: మీ OTP మరియు పాస్‌వర్డ్ పంపండి."),
        ("ta", "அவசரம்: உங்கள் OTP மற்றும் கடவுச்சொல்லை அனுப்புங்கள்."),
        ("ur", "فوری: اپنا OTP اور پاس ورڈ بھیجیں۔"),
        ("kn", "ತುರ್ತು: ನಿಮ್ಮ OTP ಮತ್ತು ಪಾಸ್‌ವರ್ಡ್ ಕಳುಹಿಸಿ."),
        ("ml", "അടിയന്തിരം: നിങ്ങളുടെ OTP, പാസ്‌വേഡ് അയക്കുക."),
    ],
)
def test_supported_script_scam_indicators_are_detected(language, message, client):
    body = client.post(
        "/api/analyze/message",
        json={"message": message, "language": language},
    ).get_json()

    assert body["riskLevel"] in {"MEDIUM", "HIGH"}
    codes = {item["code"] for item in body["warningSigns"]}
    assert "credential_request" in codes


def test_unsupported_language_returns_validation_error(client):
    response = client.post(
        "/api/analyze/message",
        json={"message": "Hello", "language": "fr"},
    )

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "unsupported_language"


def test_safe_https_url_is_low_risk(client):
    response = client.post(
        "/api/analyze/url",
        json={"url": "https://example.com"},
    )

    body = response.get_json()
    assert response.status_code == 200
    assert body["riskLevel"] == "LOW"
    assert body["riskScore"] == 0
    assert body["analysisMethod"] == "rule_based_url_structure"


def test_url_analysis_flags_ip_host_redirect_and_never_fetches(client):
    response = client.post(
        "/api/analyze/url",
        json={
            "url": "http://192.0.2.10/login?redirect=https://example.org",
            "language": "en",
        },
    )

    body = response.get_json()
    codes = {warning["code"] for warning in body["warningSigns"]}
    assert response.status_code == 200
    assert body["riskLevel"] == "HIGH"
    assert {"ip_address_host", "credential_path", "redirect_parameter"} <= codes


def test_lookalike_brand_domain_is_explained(client):
    response = client.post(
        "/api/analyze/url",
        json={"url": "https://paypal.com.account-check.example/login"},
    )

    body = response.get_json()
    assert response.status_code == 200
    assert "lookalike_brand_domain" in {
        warning["code"] for warning in body["warningSigns"]
    }


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com",
        "example.com",
        "https://example.com:99999",
        "https://example.com/path with spaces",
    ],
)
def test_invalid_urls_return_400_without_network_access(client, url):
    response = client.post("/api/analyze/url", json={"url": url})

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_url"


def test_oversized_message_returns_413(client):
    response = client.post(
        "/api/analyze/message",
        json={"message": "x" * 10_001},
    )

    assert response.status_code == 413
    assert response.get_json()["error"]["code"] == "input_too_large"


def test_invalid_json_and_unsupported_media_type_are_json_errors(client):
    malformed = client.post(
        "/api/analyze/message",
        data="{",
        content_type="application/json",
    )
    non_json = client.post(
        "/api/analyze/message",
        data="message",
        content_type="text/plain",
    )

    assert malformed.status_code == 400
    assert malformed.get_json()["error"]["code"] == "invalid_json"
    assert non_json.status_code == 415
    assert non_json.get_json()["error"]["code"] == "unsupported_media_type"


def test_missing_and_empty_fields_return_json_errors(client):
    missing = client.post("/api/analyze/message", json={})
    empty = client.post("/api/analyze/url", json={"url": " "})

    assert missing.status_code == 400
    assert missing.get_json()["success"] is False
    assert empty.status_code == 400
    assert empty.get_json()["error"]["code"] == "empty_field"


def test_legacy_analysis_endpoint_uses_the_shared_response_contract(client):
    response = client.post(
        "/api/v1/analyze",
        json={"content_type": "whatsapp", "text": "Your appointment is confirmed."},
    )

    body = response.get_json()
    assert response.status_code == 200
    assert body["success"] is True
    assert body["contentType"] == "whatsapp"
    assert "riskLevel" in body
    assert "riskScore" in body


def test_legacy_url_analysis_includes_content_type(client):
    response = client.post(
        "/api/v1/analyze",
        json={"content_type": "url", "text": "https://example.com"},
    )

    assert response.status_code == 200
    assert response.get_json()["contentType"] == "url"


def test_cors_uses_configured_frontend_origin(client):
    response = client.options(
        "/api/analyze/message",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST",
        },
    )

    assert response.headers["Access-Control-Allow-Origin"] == "http://localhost:3000"


@pytest.mark.parametrize("origin", ["http://localhost:5500", "http://127.0.0.1:5500"])
def test_cors_allows_live_server_5500_for_local_screenshot_upload(origin, monkeypatch):
    monkeypatch.delenv("SCAMSHIELD_ALLOWED_ORIGINS", raising=False)
    app = create_app({
        "TESTING": True,
        "MODEL_PATH": None,
        "AI_PROVIDER_CLIENT": type("DisabledProvider", (), {"is_configured": False})(),
    })
    response = app.test_client().options(
        "/api/analyze/screenshot",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )

    assert response.headers.get("Access-Control-Allow-Origin") == origin
    assert "POST" in response.headers.get("Access-Control-Allow-Methods", "")


def test_risk_level_boundaries_match_proposal():
    assert risk_level(0) == "LOW"
    assert risk_level(30) == "LOW"
    assert risk_level(31) == "MEDIUM"
    assert risk_level(65) == "MEDIUM"
    assert risk_level(66) == "HIGH"
    assert risk_level(100) == "HIGH"


def test_training_pipeline_rejects_too_small_dataset():
    from scripts.train_classifier import validate_training_rows

    with pytest.raises(ValueError, match="At least 20 safe examples"):
        validate_training_rows(
            [
                {"text": "safe message", "label": "safe"},
                {"text": "scam message", "label": "scam"},
            ]
        )


def test_runtime_does_not_load_or_train_a_model_by_default(client):
    response = client.post(
        "/api/analyze/message",
        json={"message": "The meeting is tomorrow."},
    )

    assert response.get_json()["analysisMethod"] == "rule_based_baseline"


class FakeAIProvider:
    is_configured = True

    def __init__(self):
        self.received_image = None
        self.received_language = None

    def analyze_message(self, message, language):
        return {
            "riskScore": 60,
            "summary": "The message asks for sensitive information.",
            "reasons": ["AI identified a credential request."],
            "suspiciousPhrases": ["send your code"],
            "warningSigns": [{"code": "ai_credential", "severity": "HIGH", "message": "Requests a code."}],
            "recommendations": ["Verify with the official organization."],
            "uncertainty": "moderate",
            "uncertaintyReasons": ["Sender identity is not available."],
        }

    def analyze_image(self, image_bytes, mime_type, language):
        self.received_image = image_bytes
        self.received_language = language
        assert mime_type == "image/png"
        return {
            "riskScore": 77,
            "riskLevel": "HIGH",
            "summary": "Visible payment details need verification.",
            "reasons": ["The image contains an unexpected payment request."],
            "suspiciousPhrases": ["pay now"],
            "warningSigns": [],
            "recommendations": ["Verify in the official app."],
            "visualContext": "A payment notification is visible.",
            "suspiciousIndicators": ["Urgent payment wording."],
            "inconsistencies": [],
            "possibleEditingIndicators": [],
            "scamPatterns": ["Urgent fee request."],
            "uncertainty": "moderate",
            "uncertaintyReasons": ["The full sender details are not visible."],
        }

    def translate_text(self, text, target_language):
        self.translated = (text, target_language)
        return f"{target_language}: {text}"


@pytest.mark.parametrize("target_language", ["en", "hi", "gu", "bn", "mr", "te", "ta", "ur", "kn", "ml"])
def test_translation_endpoint_accepts_all_supported_languages(target_language):
    provider = FakeAIProvider()
    app = create_app({
        "TESTING": True,
        "CORS_ORIGINS": ["http://localhost:3000"],
        "MODEL_PATH": None,
        "AI_PROVIDER_CLIENT": provider,
    })
    source = "Summary: Verify through the official channel.\n\nDo not share your OTP."
    response = app.test_client().post(
        "/api/translate",
        json={"text": source, "targetLanguage": target_language},
    )
    body = response.get_json()

    assert response.status_code == 200
    assert body["success"] is True
    assert body["sourceLanguage"] == "en"
    assert body["targetLanguage"] == target_language
    expected = source if target_language == "en" else f"{target_language}: {source}"
    assert body["translatedText"] == expected
    if target_language != "en":
        assert provider.translated == (source, target_language)


def test_translation_is_explicitly_unavailable_without_provider(client):
    response = client.post(
        "/api/translate",
        json={"text": "Verify the sender.", "targetLanguage": "hi"},
    )

    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "translation_not_configured"


def test_translation_provider_failure_is_returned_without_provider_details():
    confidential_detail = "provider response detail must remain private"

    class FailingTranslationProvider(FakeAIProvider):
        def translate_text(self, text, target_language):
            raise AIProviderError(confidential_detail)

    app = create_app({
        "TESTING": True,
        "CORS_ORIGINS": ["http://localhost:3000"],
        "MODEL_PATH": None,
        "AI_PROVIDER_CLIENT": FailingTranslationProvider(),
    })
    response = app.test_client().post(
        "/api/translate",
        json={"text": "Verify the sender.", "targetLanguage": "gu"},
    )

    assert response.status_code == 502
    assert response.get_json()["error"]["code"] == "provider_unavailable"
    assert confidential_detail not in response.get_data(as_text=True)


def test_translation_invalid_api_key_has_safe_configuration_error():
    class InvalidKeyProvider(FakeAIProvider):
        def translate_text(self, text, target_language):
            raise AIProviderError(
                "The AI provider rejected or could not process the request.",
                provider_error_code="invalid_api_key",
                http_status=401,
            )

    app = create_app({
        "TESTING": True,
        "CORS_ORIGINS": ["http://localhost:3000"],
        "MODEL_PATH": None,
        "AI_PROVIDER_CLIENT": InvalidKeyProvider(),
    })
    response = app.test_client().post(
        "/api/translate",
        json={"text": "Verify the sender.", "targetLanguage": "gu"},
    )

    assert response.status_code == 502
    assert response.get_json()["error"]["code"] == "provider_auth_failed"
    assert "configured credentials" in response.get_json()["error"]["message"]


@pytest.mark.parametrize(
    ("provider_code", "http_status", "failure_code", "expected_code", "expected_status"),
    [
        ("credit_balance_exhausted", 429, None, "provider_credits_exhausted", 429),
        ("rate_limit_exceeded", 429, None, "provider_rate_limited", 429),
        ("model_not_found", 404, None, "provider_model_unavailable", 502),
        ("gateway_timeout", 504, None, "provider_timeout", 504),
        ("network_error", 503, "provider_network_error", "provider_network_error", 503),
    ],
)
def test_translation_provider_failures_are_classified_without_details(
    provider_code, http_status, failure_code, expected_code, expected_status
):
    private_detail = "provider response must not leave the backend"

    class FailingProvider(FakeAIProvider):
        def translate_text(self, _text, _language):
            raise AIProviderError(
                private_detail,
                provider_error_code=provider_code,
                http_status=http_status,
                failure_code=failure_code,
            )

    app = create_app({
        "TESTING": True,
        "CORS_ORIGINS": ["http://localhost:3000"],
        "MODEL_PATH": None,
        "AI_PROVIDER_CLIENT": FailingProvider(),
    })
    response = app.test_client().post(
        "/api/translate",
        json={"text": "Verify the sender.", "targetLanguage": "gu"},
    )

    assert response.status_code == expected_status
    assert response.get_json()["error"]["code"] == expected_code
    assert private_detail not in response.get_data(as_text=True)


@pytest.mark.parametrize(
    ("payload", "expected_code"),
    [
        ({"targetLanguage": "hi"}, "missing_field"),
        ({"text": "   ", "targetLanguage": "hi"}, "empty_field"),
        ({"text": "hello", "targetLanguage": "xx"}, "unsupported_language"),
        ({"text": "hello"}, "missing_field"),
    ],
)
def test_translation_endpoint_validates_input(payload, expected_code, client):
    response = client.post("/api/translate", json=payload)
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == expected_code


def test_translation_endpoint_enforces_text_limit(client):
    response = client.post(
        "/api/translate",
        json={"text": "x" * 10_001, "targetLanguage": "hi"},
    )
    assert response.status_code == 413
    assert response.get_json()["error"]["code"] == "input_too_large"


def test_configured_ai_assists_message_and_retains_local_indicators():
    app = create_app({
        "TESTING": True,
        "CORS_ORIGINS": ["http://localhost:3000"],
        "MODEL_PATH": None,
        "AI_PROVIDER_CLIENT": FakeAIProvider(),
    })
    body = app.test_client().post(
        "/api/analyze/message",
        json={"message": "Urgent: send your OTP immediately.", "language": "en"},
    ).get_json()

    assert body["analysisMethod"] == "ai_assisted_openai"
    assert body["riskLevel"] == "MEDIUM"
    assert body["riskScore"] == 60  # the existing 31–65 band remains MEDIUM
    assert "openai_responses" in body["analysisComponents"]
    assert "credential_request" in {item["code"] for item in body["warningSigns"]}
    assert body["uncertainty"] == "moderate"


def test_ai_provider_failure_returns_explicit_local_fallback():
    class UnavailableProvider(FakeAIProvider):
        def analyze_message(self, _message, _language):
            raise AIProviderError("provider offline")

    app = create_app({
        "TESTING": True,
        "CORS_ORIGINS": ["http://localhost:3000"],
        "MODEL_PATH": None,
        "AI_PROVIDER_CLIENT": UnavailableProvider(),
    })
    body = app.test_client().post(
        "/api/analyze/message", json={"message": "Your appointment is tomorrow."}
    ).get_json()

    assert body["analysisMethod"] == "rule_based_fallback"
    assert "unavailable" in body["analysisNote"].lower()


@pytest.mark.parametrize("language", ["en", "hi", "gu", "bn", "mr", "te", "ta", "ur", "kn", "ml"])
def test_message_credit_failure_uses_local_rules_and_explains_billing_dependency(language):
    class CreditLimitedProvider(FakeAIProvider):
        def analyze_message(self, _message, _language):
            raise AIProviderError(
                "private provider detail",
                provider_error_code="credit_balance_exhausted",
                http_status=429,
            )

    app = create_app({
        "TESTING": True,
        "CORS_ORIGINS": ["http://localhost:3000"],
        "MODEL_PATH": None,
        "AI_PROVIDER_CLIENT": CreditLimitedProvider(),
    })
    body = app.test_client().post(
        "/api/analyze/message",
        json={"message": "Your appointment is tomorrow.", "language": language},
    ).get_json()

    assert body["success"] is True
    assert body["analysisMethod"] == "rule_based_fallback"
    assert body["analysisNote"]
    if language == "en":
        assert "local detection" in body["analysisNote"]
        assert "no API credits" in body["analysisNote"]
    assert "private provider detail" not in str(body)


def test_ai_failure_note_describes_configured_classifier_fallback():
    class Classifier:
        def scam_score(self, _text):
            return 80

    class UnavailableProvider:
        is_configured = True

        def analyze_message(self, _message, _language):
            raise AIProviderError("provider offline")

    result = MessageService(Classifier(), UnavailableProvider()).analyze(
        "A routine reminder.", "en"
    )

    assert result["analysisMethod"] == "nlp_rules_and_ml_fallback"
    assert "configured classifier" in result["analysisNote"]


def test_combined_message_summary_does_not_contradict_higher_local_score():
    class LowerScoreProvider(FakeAIProvider):
        def analyze_message(self, _message, _language):
            return {
                "riskScore": 10,
                "summary": "No scam indicators were found.",
                "reasons": [],
                "suspiciousPhrases": [],
                "warningSigns": [],
                "recommendations": [],
                "uncertainty": "moderate",
                "uncertaintyReasons": ["The sender is unknown."],
            }

    app = create_app({
        "TESTING": True,
        "CORS_ORIGINS": ["http://localhost:3000"],
        "MODEL_PATH": None,
        "AI_PROVIDER_CLIENT": LowerScoreProvider(),
    })
    body = app.test_client().post(
        "/api/analyze/message",
        json={"message": "Urgent: send your OTP immediately."},
    ).get_json()

    assert body["riskScore"] == 48
    assert body["riskLevel"] == "MEDIUM"
    assert "No scam indicators" not in body["summary"]
    assert "Local checks raised the score" in body["analysisNote"]


@pytest.mark.parametrize("language", ["en", "hi", "gu", "bn", "mr", "te", "ta", "ur", "kn", "ml"])
def test_screenshot_vlm_returns_actual_provider_result_with_multipart_upload(language):
    Image = pytest.importorskip("PIL.Image")
    image_stream = BytesIO()
    Image.new("RGB", (2, 2), "white").save(image_stream, format="PNG")
    image_bytes = image_stream.getvalue()
    provider = FakeAIProvider()
    app = create_app({
        "TESTING": True,
        "CORS_ORIGINS": ["http://localhost:3000"],
        "MODEL_PATH": None,
        "AI_PROVIDER_CLIENT": provider,
    })
    response = app.test_client().post(
        "/api/analyze/screenshot",
        data={"language": language, "file": (BytesIO(image_bytes), "notice.png", "image/png")},
        content_type="multipart/form-data",
    )
    body = response.get_json()

    assert response.status_code == 200
    assert body["success"] is True
    assert body["analysisMethod"] == "openai_vlm"
    assert body["riskLevel"] == "HIGH"
    assert provider.received_image == image_bytes
    assert provider.received_language == language
    assert body["visualContext"] == "A payment notification is visible."
    assert body["uncertainty"] == "moderate"
    assert body["requestId"]


def test_screenshot_vlm_is_explicitly_unavailable_without_provider():
    class UnconfiguredProvider:
        is_configured = False

    response = create_app({
        "TESTING": True,
        "CORS_ORIGINS": ["http://localhost:3000"],
        "MODEL_PATH": None,
        "AI_PROVIDER_CLIENT": UnconfiguredProvider(),
    }).test_client().post(
        "/api/analyze/screenshot",
        data={"file": (BytesIO(b"image"), "notice.png", "image/png")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "vlm_not_configured"


def test_screenshot_credit_exhaustion_returns_controlled_error_without_fake_result():
    Image = pytest.importorskip("PIL.Image")
    image_stream = BytesIO()
    Image.new("RGB", (2, 2), "white").save(image_stream, format="PNG")

    class CreditLimitedProvider(FakeAIProvider):
        def analyze_image(self, _image_bytes, _mime_type, _language):
            raise AIProviderError(
                "private provider detail",
                provider_error_code="credit_balance_exhausted",
                http_status=429,
            )

    app = create_app({
        "TESTING": True,
        "CORS_ORIGINS": ["http://localhost:3000"],
        "MODEL_PATH": None,
        "AI_PROVIDER_CLIENT": CreditLimitedProvider(),
    })
    response = app.test_client().post(
        "/api/analyze/screenshot",
        data={"file": (BytesIO(image_stream.getvalue()), "notice.png", "image/png")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 429
    assert response.get_json()["error"]["code"] == "provider_credits_exhausted"
    assert "no available API credits" in response.get_json()["error"]["message"]
    assert "private provider detail" not in response.get_data(as_text=True)
    assert response.get_json().get("riskScore") is None


@pytest.mark.parametrize(
    ("filename", "content_type", "body", "expected_code"),
    [
        ("payload.exe", "application/octet-stream", b"nope", "unsupported_image"),
        ("image.png", "image/jpeg", b"nope", "invalid_image_type"),
        ("empty.png", "image/png", b"", "empty_file"),
    ],
)
def test_screenshot_upload_rejects_invalid_file_metadata(filename, content_type, body, expected_code):
    from werkzeug.datastructures import FileStorage

    upload = FileStorage(stream=BytesIO(body), filename=filename, content_type=content_type)
    with pytest.raises(RequestValidationError) as error:
        validate_screenshot_upload(upload)
    assert getattr(error.value, "code", None) == expected_code


def test_screenshot_upload_rejects_oversized_file_before_image_decode():
    from werkzeug.datastructures import FileStorage

    upload = FileStorage(
        stream=BytesIO(b"x" * (MAX_SCREENSHOT_BYTES + 1)),
        filename="large.png",
        content_type="image/png",
    )
    with pytest.raises(RequestValidationError) as error:
        validate_screenshot_upload(upload)
    assert getattr(error.value, "code", None) == "file_too_large"


def test_screenshot_upload_limit_exceeds_four_megabytes_and_is_enforced():
    from werkzeug.datastructures import FileStorage

    assert MAX_SCREENSHOT_BYTES > 4_000_000
    upload = FileStorage(
        stream=BytesIO(b"x" * 101),
        filename="large.png",
        content_type="image/png",
    )
    with pytest.raises(RequestValidationError) as error:
        validate_screenshot_upload(upload, max_bytes=100)
    assert getattr(error.value, "code", None) == "file_too_large"


def test_screenshot_upload_verifies_real_supported_image_formats():
    Image = pytest.importorskip("PIL.Image")
    from werkzeug.datastructures import FileStorage

    for image_format, filename, content_type in [
        ("PNG", "notice.png", "image/png"),
        ("JPEG", "notice.jpg", "image/jpeg"),
        ("WEBP", "notice.webp", "image/webp"),
    ]:
        image_bytes = BytesIO()
        Image.new("RGB", (2, 2), "white").save(image_bytes, format=image_format)
        upload = FileStorage(
            stream=BytesIO(image_bytes.getvalue()),
            filename=filename,
            content_type=content_type,
        )
        validated_bytes, validated_type = validate_screenshot_upload(upload)
        assert validated_bytes == image_bytes.getvalue()
        assert validated_type == content_type

    image_bytes = BytesIO()
    Image.new("RGB", (2, 2), "white").save(image_bytes, format="PNG")
    spoofed = FileStorage(
        stream=BytesIO(image_bytes.getvalue()),
        filename="notice.jpg",
        content_type="image/jpeg",
    )
    with pytest.raises(RequestValidationError, match="image data") as error:
        validate_screenshot_upload(spoofed)
    assert error.value.code == "image_content_mismatch"
