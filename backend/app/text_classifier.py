"""Small, local TF-IDF and logistic-regression text classifier."""

import json
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline


TRAINING_DATA = Path(__file__).parent / "data" / "training_samples.json"


class ScamTextClassifier:
    """Train a reproducible baseline model from the bundled synthetic samples."""

    def __init__(self) -> None:
        samples = json.loads(TRAINING_DATA.read_text(encoding="utf-8"))
        texts = [sample["text"] for sample in samples]
        labels = [sample["label"] for sample in samples]

        self.pipeline = Pipeline(
            [
                (
                    "tfidf",
                    TfidfVectorizer(
                        lowercase=True,
                        strip_accents="unicode",
                        ngram_range=(1, 2),
                        sublinear_tf=True,
                        max_features=10_000,
                    ),
                ),
                (
                    "classifier",
                    LogisticRegression(
                        class_weight="balanced",
                        max_iter=1_000,
                        random_state=42,
                    ),
                ),
            ]
        )
        self.pipeline.fit(texts, labels)

    def scam_probability(self, text: str) -> float:
        """Return the model probability for the scam class."""
        probabilities = self.pipeline.predict_proba([text])[0]
        classes = self.pipeline.named_steps["classifier"].classes_
        scam_index = list(classes).index("scam")
        return float(probabilities[scam_index])
