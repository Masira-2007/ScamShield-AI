"""Load an operator-trained scam classifier when one is configured."""

from pathlib import Path

import joblib

from ..services.nlp_service import normalize_text


class RiskClassifier:
    """Optional TF-IDF classifier; no model is bundled or trained at startup."""

    def __init__(self, model_path: str | None = None) -> None:
        self.pipeline = None
        if not model_path:
            return

        artifact = Path(model_path).expanduser()
        if not artifact.is_file():
            raise FileNotFoundError(
                f"Configured ScamShield model artifact was not found: {artifact}"
            )

        # Joblib artifacts use pickle internally; only load locally trusted files.
        self.pipeline = joblib.load(artifact)
        if not callable(getattr(self.pipeline, "predict_proba", None)):
            raise ValueError("The configured model must implement predict_proba.")
        classes = list(getattr(self.pipeline, "classes_", []))
        if "scam" not in classes:
            raise ValueError("The configured model must include the scam class.")

    @property
    def is_loaded(self) -> bool:
        return self.pipeline is not None

    def scam_score(self, text: str) -> int | None:
        if self.pipeline is None:
            return None
        probabilities = self.pipeline.predict_proba([normalize_text(text)])[0]
        scam_index = list(self.pipeline.classes_).index("scam")
        return round(float(probabilities[scam_index]) * 100)
