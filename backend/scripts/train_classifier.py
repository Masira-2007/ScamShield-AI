"""Train an optional TF-IDF model from a reviewed, labeled CSV dataset."""

import argparse
import csv
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from app.services.nlp_service import normalize_text


MINIMUM_SAMPLES_PER_CLASS = 20


def validate_training_rows(
    rows: Iterable[dict[str, str | None]],
) -> tuple[list[str], list[str]]:
    texts: list[str] = []
    labels: list[str] = []
    for row in rows:
        text = normalize_text(row.get("text") or "")
        label = (row.get("label") or "").strip().lower()
        if not text:
            continue
        if label not in {"safe", "scam"}:
            raise ValueError("Each non-empty row must have label safe or scam.")
        texts.append(text)
        labels.append(label)

    counts = Counter(labels)
    for label in ("safe", "scam"):
        if counts[label] < MINIMUM_SAMPLES_PER_CLASS:
            raise ValueError(
                f"At least {MINIMUM_SAMPLES_PER_CLASS} {label} examples are required."
            )
    return texts, labels


def read_training_rows(dataset_path: Path) -> tuple[list[str], list[str]]:
    with dataset_path.open("r", encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        if not reader.fieldnames or not {"text", "label"}.issubset(reader.fieldnames):
            raise ValueError("CSV must contain text and label columns.")
        return validate_training_rows(reader)


def train_classifier(dataset_path: Path, output_path: Path) -> int:
    """Fit and save a model; callers are responsible for dataset quality/licensing."""
    texts, labels = read_training_rows(dataset_path)
    pipeline = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    token_pattern=r"(?u)\b\w+\b",
                    max_features=50_000,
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
    pipeline.fit(texts, labels)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, output_path)
    return len(texts)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data",
        required=True,
        type=Path,
        help="Reviewed CSV file with text,label columns and safe/scam labels.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("models/scamshield_pipeline.joblib"),
        help="Output model path (default: models/scamshield_pipeline.joblib).",
    )
    arguments = parser.parse_args()

    sample_count = train_classifier(arguments.data, arguments.output)
    print(
        f"Saved a model using {sample_count} labeled rows to "
        f"{arguments.output}. Evaluate it on a separate held-out dataset before use."
    )


if __name__ == "__main__":
    main()
