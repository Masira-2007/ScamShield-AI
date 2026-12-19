"""URL analysis service with strict local-only parsing."""

from ..url_analyzer import inspect_url
from ..utils.risk_scoring import localized_assessment
from ..utils.validators import RequestValidationError


NO_URL_INDICATORS = {
    "en": "No unusual URL structure indicators were detected.",
    "hi": "URL की कोई असामान्य संरचना नहीं मिली।",
    "gu": "URL ની કોઈ અસામાન્ય રચના મળી નથી.",
    "bn": "URL-এর গঠনে অস্বাভাবিক কোনো লক্ষণ পাওয়া যায়নি।",
    "mr": "URL च्या रचनेत असामान्य चिन्हे आढळली नाहीत.",
    "te": "URL నిర్మాణంలో అసాధారణ సూచనలు కనిపించలేదు.",
    "ta": "URL அமைப்பில் அசாதாரண அறிகுறிகள் எதுவும் காணப்படவில்லை.",
    "ur": "URL کی ساخت میں کوئی غیر معمولی علامت نہیں ملی۔",
    "kn": "URL ರಚನೆಯಲ್ಲಿ ಅಸಾಮಾನ್ಯ ಸೂಚನೆಗಳು ಕಂಡುಬಂದಿಲ್ಲ.",
    "ml": "URL ഘടനയിൽ അസാധാരണ സൂചനകളൊന്നും കണ്ടെത്തിയില്ല.",
}


class URLService:
    def analyze(self, url: str, language: str) -> dict:
        try:
            score, signals = inspect_url(url, language)
        except ValueError as error:
            raise RequestValidationError("invalid_url", str(error)) from error

        assessment = localized_assessment(score, language)
        reasons = list(dict.fromkeys(signal["message"] for signal in signals))
        if not reasons:
            reasons = [NO_URL_INDICATORS.get(language, NO_URL_INDICATORS["en"])]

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
