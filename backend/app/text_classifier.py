"""Legacy import path for the optional, operator-trained classifier."""

from .models.risk_classifier import RiskClassifier


class ScamTextClassifier:
    """Compatibility wrapper; it does not train or bundle a model."""

    def __init__(self, model_path: str | None = None) -> None:
        self.classifier = RiskClassifier(model_path)

    def scam_probability(self, text: str) -> float | None:
        score = self.classifier.scam_score(text)
        return None if score is None else score / 100
