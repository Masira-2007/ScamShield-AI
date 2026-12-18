"""Explainable message analysis for English and Hindi text."""

import re

from ..models.risk_classifier import RiskClassifier
from ..utils.risk_scoring import localized_assessment
from ..url_analyzer import extract_urls, inspect_url
from .nlp_service import normalize_text, tokenize


RULES = (
    (
        "high_pressure",
        (
            re.compile(
                r"\b(?:urgent|immediately|act now|right away|final warning|"
                r"within\s+\d+\s+hours?|account(?: is| will be)?\s+"
                r"(?:locked|suspended|closed))\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"(?:तुरंत|तत्काल|अभी कार्यवाही|आज ही|जल्दी करें|"
                r"खाता\s*(?:बंद|लॉक|निलंबित))",
                re.IGNORECASE,
            ),
        ),
        18,
        "MEDIUM",
        "Uses urgent or threatening language",
        "तत्काल या धमकी भरी भाषा का उपयोग करता है",
    ),
    (
        "credential_request",
        (
            re.compile(
                r"\b(?:otp|one[- ]time (?:password|code)|password|passcode|"
                r"pin|cvv|security code|card details|bank details)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"(?:ओटीपी|ओटिपी|वन टाइम पासवर्ड|पासवर्ड|पिन|"
                r"गोपनीय कोड|सुरक्षा कोड|कार्ड विवरण)",
                re.IGNORECASE,
            ),
        ),
        30,
        "HIGH",
        "Requests a one-time code, password, or sensitive information",
        "OTP, पासवर्ड या संवेदनशील जानकारी मांगता है",
    ),
    (
        "payment_request",
        (
            re.compile(
                r"\b(?:send (?:money|payment|crypto)|pay (?:the |a |an )?"
                r"(?:fee|tax|customs)|transfer (?:money|funds)|"
                r"verification fee|gift card|wire transfer)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"(?:पैसे भेजें|राशि भेजें|भुगतान करें|शुल्क जमा करें|"
                r"फीस जमा करें|धनराशि ट्रांसफर|गिफ्ट कार्ड)",
                re.IGNORECASE,
            ),
        ),
        22,
        "MEDIUM",
        "Requests an unexpected payment or transfer",
        "अनपेक्षित भुगतान या धन हस्तांतरण मांगता है",
    ),
    (
        "impersonation",
        (
            re.compile(
                r"\b(?:bank|government|tax office|police|delivery|support)\b"
                r".{0,55}\b(?:verify|confirm|unlock|restore|suspend|account)\b|"
                r"\b(?:verify|confirm|unlock|restore|suspend)\b.{0,55}"
                r"\b(?:bank|government|tax office|account|parcel|delivery)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"(?=.*(?:बैंक|सरकार|आयकर विभाग|पुलिस|डिलीवरी|खाता))"
                r"(?=.*(?:सत्यापन|पुष्टि|अनलॉक|बंद|लॉक|जमा))",
                re.IGNORECASE,
            ),
        ),
        20,
        "MEDIUM",
        "May impersonate a bank, government office, or delivery service",
        "बैंक, सरकारी विभाग या डिलीवरी सेवा का रूप धर सकता है",
    ),
    (
        "unexpected_prize",
        (
            re.compile(
                r"\b(?:you (?:have )?won|winner|lottery|prize|reward|"
                r"claim your (?:prize|reward|cash))\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"(?:आपने.{0,20}जीता|इनाम|लॉटरी|पुरस्कार|विजेता|इनाम पाने)",
                re.IGNORECASE,
            ),
        ),
        22,
        "MEDIUM",
        "Mentions an unexpected prize, lottery, or reward",
        "अनपेक्षित इनाम, लॉटरी या पुरस्कार का उल्लेख करता है",
    ),
    (
        "social_engineering",
        (
            re.compile(
                r"\b(?:keep (?:this )?confidential|do not tell anyone|"
                r"don't tell anyone|act alone|bypass the normal process)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"(?:किसी को न बताएं|गोपनीय रखें|किसी से साझा न करें|"
                r"सिर्फ मेरे साथ)",
                re.IGNORECASE,
            ),
        ),
        20,
        "MEDIUM",
        "Uses secrecy or isolation to pressure the recipient",
        "गोपनीयता या अलगाव के जरिए दबाव बनाता है",
    ),
)

NEGATED_CREDENTIAL = (
    re.compile(
        r"\b(?:never|do not|don't|avoid)\s+(?:share|send|give|provide|"
        r"enter|reveal)\s+(?:your\s+)?$",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:ओटीपी|ओटिपी|पासवर्ड|पिन)\s*(?:को\s*)?"
        r"(?:कभी न|नहीं|मत)\s*(?:भेजें|बताएं|साझा करें)",
        re.IGNORECASE,
    ),
)


class MessageService:
    def __init__(self, classifier: RiskClassifier) -> None:
        self.classifier = classifier

    def analyze(self, message: str, language: str) -> dict:
        normalized = " ".join(tokenize(message))
        signals: list[dict] = []
        suspicious_phrases: list[str] = []
        rule_score = 0
        codes: set[str] = set()

        for code, patterns, points, severity, english, hindi in RULES:
            if code in codes:
                continue
            for pattern in patterns:
                match = pattern.search(normalized)
                if not match:
                    continue
                if code == "credential_request" and self._is_negated(
                    normalized, match.start()
                ):
                    continue

                label = hindi if language == "hi" else english
                signals.append(
                    {
                        "code": code,
                        "severity": severity,
                        "message": label,
                    }
                )
                rule_score += points
                phrase = match.group(0).strip()
                if phrase and phrase not in suspicious_phrases:
                    suspicious_phrases.append(phrase[:120])
                codes.add(code)
                break

        url_risk, url_signals = self._inspect_message_urls(message, language)
        signals.extend(url_signals)
        if url_risk:
            rule_score += min(30, url_risk)

        model_score = self.classifier.scam_score(normalized)
        if model_score is None:
            final_score = min(100, rule_score)
            method = "rule_based_baseline"
        else:
            final_score = round(0.75 * min(100, rule_score) + 0.25 * model_score)
            method = "nlp_rules_and_ml"

        return self._format_result(
            final_score,
            language,
            signals,
            suspicious_phrases,
            method,
        )

    @staticmethod
    def _is_negated(text: str, match_start: int) -> bool:
        prefix = text[max(0, match_start - 42) : match_start]
        return any(pattern.search(prefix) for pattern in NEGATED_CREDENTIAL)

    @staticmethod
    def _inspect_message_urls(message: str, language: str) -> tuple[int, list[dict]]:
        urls = extract_urls(message)
        if not urls:
            return 0, []

        results = [inspect_url(url, language) for url in urls]
        risk = max((score for score, _signals in results), default=0)
        combined: list[dict] = []
        seen: set[str] = set()
        for _score, signals in results:
            for signal in signals:
                if signal["code"] not in seen:
                    combined.append(signal)
                    seen.add(signal["code"])
        if risk:
            label = (
                "संदिग्ध लिंक की संरचना मिली"
                if language == "hi"
                else "The message contains a structurally suspicious link"
            )
            combined.insert(
                0,
                {
                    "code": "suspicious_link",
                    "severity": "HIGH" if risk >= 31 else "MEDIUM",
                    "message": label,
                },
            )
        return risk, combined

    @staticmethod
    def _format_result(
        score: int,
        language: str,
        signals: list[dict],
        suspicious_phrases: list[str],
        method: str,
    ) -> dict:
        assessment = localized_assessment(score, language)
        reasons = list(dict.fromkeys(signal["message"] for signal in signals))
        if not reasons:
            reasons = [
                "कोई उच्च-जोखिम संकेत नहीं मिला।"
                if language == "hi"
                else "No high-risk indicators were detected."
            ]
        return {
            "success": True,
            "language": language,
            "analysisMethod": method,
            "riskLevel": assessment["riskLevel"],
            "riskScore": max(0, min(100, int(score))),
            "summary": assessment["summary"],
            "reasons": reasons,
            "suspiciousPhrases": suspicious_phrases,
            "warningSigns": [
                {key: value for key, value in signal.items() if key != "points"}
                for signal in signals
            ],
            "recommendations": assessment["recommendations"],
        }
