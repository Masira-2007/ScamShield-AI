"""Risk score thresholds and localized user-facing guidance."""


def risk_level(score: int) -> str:
    if score <= 30:
        return "LOW"
    if score <= 65:
        return "MEDIUM"
    return "HIGH"


def localized_assessment(score: int, language: str) -> dict:
    level = risk_level(score)
    if language == "hi":
        summaries = {
            "LOW": "कोई स्पष्ट धोखाधड़ी संकेत नहीं मिला।",
            "MEDIUM": "कुछ संदिग्ध संकेत मिले हैं। आगे बढ़ने से पहले पुष्टि करें।",
            "HIGH": "कई गंभीर संकेत मिले हैं। यह संदेश या लिंक धोखाधड़ी वाला हो सकता है।",
        }
        recommendations = {
            "LOW": [
                "अनपेक्षित संदेश होने पर भेजने वाले की पुष्टि आधिकारिक माध्यम से करें।"
            ],
            "MEDIUM": [
                "OTP, पासवर्ड या भुगतान जानकारी साझा न करें।",
                "संबंधित संस्था से उसके आधिकारिक ऐप या वेबसाइट पर संपर्क करें।",
            ],
            "HIGH": [
                "लिंक न खोलें और पैसे न भेजें।",
                "संस्था से पहले से ज्ञात आधिकारिक माध्यम से संपर्क करें।",
            ],
        }
    else:
        summaries = {
            "LOW": "No clear scam indicators were detected.",
            "MEDIUM": "Some suspicious indicators are present; verify before acting.",
            "HIGH": "Multiple serious indicators were found; this may be a scam.",
        }
        recommendations = {
            "LOW": [
                "If the message was unexpected, verify the sender through an official channel."
            ],
            "MEDIUM": [
                "Do not share one-time codes, passwords, or payment details.",
                "Contact the organization through its official app or website.",
            ],
            "HIGH": [
                "Do not open the link or send money.",
                "Contact the organization through a known official channel.",
            ],
        }

    return {
        "riskLevel": level,
        "summary": summaries[level],
        "recommendations": recommendations[level],
    }
