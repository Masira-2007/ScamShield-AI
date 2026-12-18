"""Contract checks for the Flask analysis API."""

import sys
from pathlib import Path

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from app import create_app  # noqa: E402


@pytest.fixture()
def client():
    app = create_app({"TESTING": True})
    return app.test_client()


def test_health(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}


def test_message_analysis_returns_contract(client):
    response = client.post(
        "/api/v1/analyze",
        json={
            "content_type": "sms",
            "text": "Urgent: your bank account is locked. Share your OTP now using http://192.0.2.4/verify",
        },
    )

    body = response.get_json()
    assert response.status_code == 200
    assert body["content_type"] == "sms"
    assert 0 <= body["risk_score"] <= 100
    assert body["risk_level"] in {"low", "medium", "high"}
    assert body["prediction"] in {"safe", "suspicious", "scam"}
    assert 0 <= body["confidence"] <= 1
    assert body["signals"]
    assert body["request_id"]
    assert body["recommendation"]


@pytest.mark.parametrize("content_type", ["whatsapp", "email"])
def test_supported_message_types_are_accepted(client, content_type):
    response = client.post(
        "/api/v1/analyze",
        json={"content_type": content_type, "text": "Your appointment is confirmed."},
    )

    assert response.status_code == 200
    assert response.get_json()["content_type"] == content_type


def test_url_analysis_uses_local_url_features(client):
    response = client.post(
        "/api/v1/analyze",
        json={"content_type": "url", "text": "http://192.0.2.4/login/verify"},
    )

    body = response.get_json()
    assert response.status_code == 200
    assert body["risk_score"] >= 35
    assert "ip_address_host" in {signal["code"] for signal in body["signals"]}


def test_url_with_sign_in_path_is_not_marked_safe(client):
    response = client.post(
        "/api/v1/analyze",
        json={"content_type": "url", "text": "http://example.com/login"},
    )

    body = response.get_json()
    assert response.status_code == 200
    assert body["risk_level"] in {"medium", "high"}
    assert body["prediction"] != "safe"


@pytest.mark.parametrize(
    ("payload", "expected_code", "expected_status"),
    [
        ({"content_type": "fax", "text": "hello"}, "invalid_content_type", 400),
        ({"content_type": "email", "text": "  "}, "empty_text", 400),
        ({"content_type": "sms", "text": 123}, "invalid_text", 400),
        ({"content_type": "sms", "text": "x" * 10_001}, "input_too_large", 413),
    ],
)
def test_invalid_requests_have_stable_error_shape(
    client, payload, expected_code, expected_status
):
    response = client.post("/api/v1/analyze", json=payload)

    assert response.status_code == expected_status
    assert response.get_json()["error"]["code"] == expected_code


def test_malformed_json_has_stable_error_shape(client):
    response = client.post(
        "/api/v1/analyze",
        data="{",
        content_type="application/json",
    )

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_json"
