"""Compatibility facade around the modular analysis services."""


class ScamAnalyzer:
    def __init__(self, message_service, url_service) -> None:
        self.message_service = message_service
        self.url_service = url_service

    def analyze(self, content_type: str, text: str, language: str = "en") -> dict:
        if content_type == "url":
            return self.url_service.analyze(text, language)
        result = self.message_service.analyze(text, language)
        result["contentType"] = content_type
        return result
