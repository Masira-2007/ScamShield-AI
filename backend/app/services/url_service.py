"""URL analysis service with strict local-only parsing."""

from ..url_analyzer import inspect_url
from ..utils.risk_scoring import localized_assessment
from ..utils.validators import RequestValidationError


class URLService:
    def analyze(self, url: str, language: str) -> dict:
        try:
            score, signals = inspect_url(url, language)
        except ValueError as error:
            raise RequestValidationError("invalid_url", str(error)) from error

        assessment = localized_assessment(score, language)
        reasons = list(dict.fromkeys(signal["message"] for signal in signals))
        if not reasons:
            reasons = [
                "कोई असामान्य URL संकेत नहीं मिला।"
                if language == "hi"
                else "No unusual URL structure indicators were detected."
            ]

        return {
            "success": True,
            "language": language,
            "analysisMethod": "rule_based_url_structure",
            "riskLevel": assessment["riskLevel"],
            "riskScore": score,
            "summary": assessment["summary"],
            "reasons": reasons,
            "suspiciousPhrases": [],
            "warningSigns": [
                {key: value for key, value in signal.items() if key != "points"}
                for signal in signals
            ],
            "recommendations": assessment["recommendations"],
        }
