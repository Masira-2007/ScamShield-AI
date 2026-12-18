"""Combine the local text model with explainable scam and URL indicators."""

import re

from .text_classifier import ScamTextClassifier
from .url_analyzer import inspect_url, inspect_urls_in_text


TEXT_RULES = (
    (
        "credential_request",
        re.compile(
            r"\b(?:otp|one[\s-]?time (?:password|code)|password|passcode|pin|cvv|"
            r"security code|card details|bank login|bank details)\b",
            re.IGNORECASE,
        ),
        "Requests sensitive sign-in or payment information",
        "high",
    ),
    (
        "high_pressure",
        re.compile(
            r"\b(?:act now|immediately|urgent|final warning|within \d+ hours?|"
            r"account will be (?:closed|suspended|locked)|avoid (?:a )?penalty)\b",
            re.IGNORECASE,
        ),
        "Uses urgent or high-pressure language",
        "medium",
    ),
    (
        "money_or_prize",
        re.compile(
            r"\b(?:claim (?:your )?(?:prize|reward|refund)|processing fee|"
            r"pay (?:a )?(?:fee|tax|customs)|guaranteed (?:returns|profit)|"
            r"send cryptocurrency|double your (?:money|deposit))\b",
            re.IGNORECASE,
        ),
        "Mentions an unexpected payment, prize, or guaranteed return",
        "medium",
    ),
    (
        "account_impersonation",
        re.compile(
            r"\b(?:bank|government|delivery|support|security team|tax office)\b"
            r".{0,45}\b(?:verify|confirm|restore|unlock|suspend|release)\b|"
            r"\b(?:verify|confirm|restore|unlock|suspend|release)\b.{0,45}"
            r"\b(?:bank|government|delivery|account|package|parcel)\b",
            re.IGNORECASE,
        ),
        "Claims an account or delivery needs immediate action",
        "medium",
    ),
)


class ScamAnalyzer:
    """Score SMS, WhatsApp, email text, and URLs."""

    def __init__(self) -> None:
        self.classifier = ScamTextClassifier()

    def analyze(self, content_type: str, text: str) -> dict:
        if content_type == "url":
            risk_score, signals = inspect_url(text)
        else:
            model_risk = self.classifier.scam_probability(text)
            rule_score, signals = self._inspect_message(text)
            url_score, url_signals = inspect_urls_in_text(text)
            signals.extend(url_signals)
            rule_score = min(100, rule_score + url_score)
            risk_score = round((0.55 * model_risk * 100) + (0.45 * rule_score))

        risk_score = max(0, min(100, int(risk_score)))
        if risk_score < 35:
            risk_level = "low"
            prediction = "safe"
            recommendation = (
                "No clear warning signs were found. Verify the sender if the message was unexpected."
            )
        elif risk_score < 70:
            risk_level = "medium"
            prediction = "suspicious"
            recommendation = (
                "Do not share passwords, PINs, or one-time codes. Verify through the service's official app or website."
            )
        else:
            risk_level = "high"
            prediction = "scam"
            recommendation = (
                "Do not click the link or send money. Contact the organization through a known official channel."
            )

        if not signals:
            signals = [
                {
                    "code": "no_high_risk_signals",
                    "label": "No high-risk indicators were detected",
                    "severity": "low",
                }
            ]

        confidence = round(0.5 + abs(risk_score - 50) / 100, 2)
        return {
            "content_type": content_type,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "prediction": prediction,
            "confidence": confidence,
            "signals": signals,
            "recommendation": recommendation,
        }

    @staticmethod
    def _inspect_message(text: str) -> tuple[int, list[dict[str, str]]]:
        points = 0
        signals: list[dict[str, str]] = []

        for code, pattern, label, severity in TEXT_RULES:
            if code == "credential_request":
                safety_warning = re.search(
                    r"\b(?:never|do not|don't|avoid)\s+"
                    r"(?:share|send|give|provide|enter|click)\b.{0,50}"
                    r"\b(?:otp|password|passcode|pin|cvv|security code)\b",
                    text,
                    re.IGNORECASE,
                )
                if safety_warning:
                    continue
            if pattern.search(text):
                signals.append({"code": code, "label": label, "severity": severity})
                points += {"low": 10, "medium": 22, "high": 35}[severity]

        return min(points, 100), signals
