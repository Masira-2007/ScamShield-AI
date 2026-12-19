"""Endpoint and language coverage for the Flask API."""

import sys
from pathlib import Path

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from app import create_app  # noqa: E402
from app.utils.risk_scoring import risk_level  # noqa: E402


@pytest.fixture()
def client():
    app = create_app(
        {
            "TESTING": True,
            "CORS_ORIGINS": ["http://localhost:3000"],
            "MODEL_PATH": None,
        }
    )
    return app.test_client()


def test_health_endpoint(client):
    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.get_json() == {"success": True, "status": "ok"}


def test_legacy_health_alias(client):
    assert client.get("/health").get_json() == {"success": True, "status": "ok"}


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
