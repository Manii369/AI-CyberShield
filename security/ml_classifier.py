"""Local synthetic-text classifier; it is a demo signal, never an enforcement layer."""

import argparse
import csv
import json
import os
import pickle
import tempfile
import warnings
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = PROJECT_ROOT / "data" / "synthetic_web_requests.csv"
DEFAULT_MODEL_PATH = PROJECT_ROOT / "instance" / "cybershield-model.joblib"
LABELS = ("benign", "sqli_like", "xss_like")
DEMO_SAMPLE_IDS = ("benign_search", "sqli_or", "xss_script")


class ProbabilisticTextModel(Protocol):
    classes_: object

    def predict(self, samples: list[str]) -> object: ...

    def predict_proba(self, samples: list[str]) -> object: ...


@dataclass(frozen=True)
class SyntheticSample:
    sample_id: str
    label: str
    text: str


@dataclass(frozen=True)
class ModelStatus:
    available: bool
    name: str
    message: str


@dataclass(frozen=True)
class Prediction:
    available: bool
    predicted_class: str | None
    probabilities: dict[str, float]
    reason: str | None = None


class LocalTextClassifier:
    def __init__(
        self,
        model: ProbabilisticTextModel | None = None,
        unavailable_reason: str = "Model has not been loaded.",
    ):
        self._model = model
        self._unavailable_reason = unavailable_reason

    @property
    def status(self):
        if self._model is None:
            return ModelStatus(
                available=False,
                name="TF-IDF + Logistic Regression",
                message=self._unavailable_reason,
            )
        return ModelStatus(
            available=True,
            name="TF-IDF character n-grams + Logistic Regression",
            message="Locally trained model loaded; predictions are informational only.",
        )

    def predict(self, text: str) -> Prediction:
        if not isinstance(text, str) or not text.strip() or len(text) > 512:
            raise ValueError("Classifier input must contain 1 to 512 characters.")
        if self._model is None:
            return Prediction(
                available=False,
                predicted_class=None,
                probabilities={},
                reason=self._unavailable_reason,
            )
        try:
            predicted = self._model.predict([text])[0]
            classes = self._model.classes_
            probability_row = self._model.predict_proba([text])[0]
            probabilities = {
                str(label): float(probability)
                for label, probability in zip(classes, probability_row, strict=True)
            }
            return Prediction(
                available=True,
                predicted_class=str(predicted),
                probabilities=probabilities,
            )
        except (AttributeError, TypeError, ValueError, IndexError) as error:
            return Prediction(
                available=False,
                predicted_class=None,
                probabilities={},
                reason=f"Model prediction failed ({type(error).__name__}).",
            )


def load_synthetic_samples(dataset_path: Path = DATASET_PATH) -> list[SyntheticSample]:
    samples = []
    sample_ids = set()
    texts = set()
    with dataset_path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        if reader.fieldnames != ["sample_id", "label", "text"]:
            raise ValueError("Synthetic dataset must have sample_id, label, and text columns.")
        for row in reader:
            sample_id = (row["sample_id"] or "").strip()
            label = (row["label"] or "").strip()
            text = (row["text"] or "").strip()
            if not sample_id or not text or label not in LABELS:
                raise ValueError("Synthetic dataset contains an empty or unsupported row.")
            if sample_id in sample_ids or text in texts:
                raise ValueError("Synthetic dataset must not contain duplicate IDs or texts.")
            sample_ids.add(sample_id)
            texts.add(text)
            samples.append(SyntheticSample(sample_id, label, text))
    if not samples:
        raise ValueError("Synthetic dataset is empty.")
    return samples


def get_demo_samples():
    samples_by_id = {
        sample.sample_id: sample for sample in load_synthetic_samples()
    }
    return [samples_by_id[sample_id] for sample_id in DEMO_SAMPLE_IDS]


def _build_pipeline():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline

    return Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    analyzer="char",
                    ngram_range=(2, 5),
                    min_df=1,
                    sublinear_tf=True,
                ),
            ),
            (
                "classifier",
                LogisticRegression(
                    max_iter=1000,
                    random_state=42,
                ),
            ),
        ]
    )


def train_and_evaluate(
    dataset_path: Path = DATASET_PATH,
    model_path: Path | None = None,
    test_size: float = 0.25,
    random_state: int = 42,
):
    from sklearn.metrics import accuracy_score, classification_report
    from sklearn.model_selection import train_test_split

    samples = load_synthetic_samples(dataset_path)
    counts = Counter(sample.label for sample in samples)
    if set(counts) != set(LABELS) or min(counts.values()) < 2:
        raise ValueError("Each expected category needs at least two synthetic examples.")

    texts = [sample.text for sample in samples]
    labels = [sample.label for sample in samples]
    train_texts, test_texts, train_labels, test_labels = train_test_split(
        texts,
        labels,
        test_size=test_size,
        random_state=random_state,
        stratify=labels,
    )

    evaluation_model = _build_pipeline()
    evaluation_model.fit(train_texts, train_labels)
    predicted_labels = evaluation_model.predict(test_texts)
    report = classification_report(
        test_labels,
        predicted_labels,
        labels=list(LABELS),
        output_dict=True,
        zero_division=0,
    )
    metrics = {
        "accuracy": float(accuracy_score(test_labels, predicted_labels)),
        "macro_f1": float(report["macro avg"]["f1-score"]),
        "test_samples": len(test_texts),
        "test_support_by_class": {
            label: int(report[label]["support"]) for label in LABELS
        },
        "classification_report": {
            label: {
                "precision": float(report[label]["precision"]),
                "recall": float(report[label]["recall"]),
                "f1_score": float(report[label]["f1-score"]),
                "support": int(report[label]["support"]),
            }
            for label in LABELS
        },
    }

    if model_path is not None:
        import joblib

        final_model = _build_pipeline()
        final_model.fit(texts, labels)
        _save_model(final_model, model_path, joblib)
    return metrics


def _save_model(model, model_path: Path, joblib):
    model_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            prefix=f".{model_path.name}.",
            suffix=".tmp",
            dir=model_path.parent,
            delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
        joblib.dump(model, temporary_path)
        os.replace(temporary_path, model_path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def load_classifier(model_path: Path = DEFAULT_MODEL_PATH) -> LocalTextClassifier:
    if not model_path.is_file():
        return LocalTextClassifier(
            unavailable_reason="Model artifact is missing; train the local model first."
        )
    try:
        import joblib
        from sklearn.exceptions import InconsistentVersionWarning
    except ImportError:
        return LocalTextClassifier(unavailable_reason="scikit-learn is not installed.")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", InconsistentVersionWarning)
            model = joblib.load(model_path)
        if not all(
            callable(getattr(model, method, None))
            for method in ("predict", "predict_proba")
        ) or not hasattr(model, "classes_"):
            raise ValueError("Model artifact does not support probability predictions.")
        if set(str(label) for label in model.classes_) != set(LABELS):
            raise ValueError("Model artifact has unexpected training categories.")
        return LocalTextClassifier(model)
    except InconsistentVersionWarning:
        return LocalTextClassifier(
            unavailable_reason="Model was saved by a different scikit-learn version; train it again."
        )
    except (
        AttributeError,
        EOFError,
        ImportError,
        KeyError,
        OSError,
        pickle.PickleError,
        TypeError,
        ValueError,
    ) as error:
        return LocalTextClassifier(
            unavailable_reason=f"Model could not be loaded ({type(error).__name__})."
        )


def load_or_train(model_path: Path) -> LocalTextClassifier:
    """Load the model. Train it first if it is missing or from another scikit-learn version."""
    classifier = load_classifier(model_path)
    if not classifier.status.available:
        try:
            train_and_evaluate(model_path=model_path)
        except (ImportError, OSError, ValueError):
            return classifier
        classifier = load_classifier(model_path)
    return classifier


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("train", "evaluate"))
    parser.add_argument("--dataset", type=Path, default=DATASET_PATH)
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL_PATH)
    args = parser.parse_args()

    metrics = train_and_evaluate(
        dataset_path=args.dataset,
        model_path=args.model if args.command == "train" else None,
    )
    print(json.dumps(metrics, indent=2, sort_keys=True))
    if args.command == "train":
        print(f"Saved local model to {args.model}")


if __name__ == "__main__":
    main()
