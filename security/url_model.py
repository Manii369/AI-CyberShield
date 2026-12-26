"""Phishing-URL classifier: hashed character n-grams plus explainable lexical features.

The trained weights are stored as plain arrays (.npz, loaded with allow_pickle=False), so
loading a model file cannot execute code and does not depend on a scikit-learn version.
"""

import argparse
import json
import random
import urllib.request
from pathlib import Path

import numpy as np

from security.url_features import (
    FEATURE_NAMES,
    InvalidUrl,
    lexical_features,
    model_text,
    parse_url,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MODEL_PATH = PROJECT_ROOT / "models" / "url_model.npz"
CARD_PATH = PROJECT_ROOT / "models" / "url_model.json"
HASH_BITS = 16
SOURCES = {
    "legitimate": "https://raw.githubusercontent.com/ebubekirbbr/pdd/master/input/data_legitimate_36400.json",
    "phishing": "https://raw.githubusercontent.com/ebubekirbbr/pdd/master/input/data_phishing_37175.json",
}


def _vectorizer():
    from sklearn.feature_extraction.text import HashingVectorizer

    return HashingVectorizer(
        analyzer="char", ngram_range=(3, 5), n_features=2**HASH_BITS,
        alternate_sign=False, norm="l2", lowercase=False,
    )


class UrlModel:
    def __init__(self, coef=None, intercept=0.0, card=None, reason=None):
        self.coef = coef
        self.intercept = intercept
        self.card = card or {}
        self.reason = reason
        self._hasher = _vectorizer() if coef is not None else None

    @property
    def available(self):
        return self.coef is not None

    def predict(self, parsed):
        """Return the phishing probability and the lexical features that moved it most."""
        if not self.available:
            return {"available": False, "reason": self.reason}
        row = self._hasher.transform([model_text(parsed)])
        lexical = np.asarray(lexical_features(parsed))
        split = 2**HASH_BITS
        text_score = float(row.dot(self.coef[:split])[0])
        contributions = lexical * self.coef[split:]
        logit = self.intercept + text_score + float(contributions.sum())
        ranked = sorted(zip(FEATURE_NAMES, contributions), key=lambda item: -abs(item[1]))
        factors = [("Character patterns in the URL", text_score)] + [
            (name, float(value)) for name, value in ranked if abs(value) >= 0.05
        ][:5]
        return {
            "available": True,
            "probability": float(1 / (1 + np.exp(-np.clip(logit, -50, 50)))),
            "factors": [
                {"name": name, "weight": round(value, 2)}
                for name, value in sorted(factors, key=lambda item: -abs(item[1]))
            ],
        }


def load_url_model(path=MODEL_PATH, card_path=CARD_PATH):
    try:
        with np.load(path, allow_pickle=False) as data:
            coef = data["coef"].astype(np.float64)
            intercept = float(data["intercept"])
        if coef.shape != (2**HASH_BITS + len(FEATURE_NAMES),):
            raise ValueError("unexpected weight shape")
        card = json.loads(Path(card_path).read_text(encoding="utf-8"))
        return UrlModel(coef, intercept, card)
    except FileNotFoundError:
        return UrlModel(reason="The URL model file is missing. Train it first.")
    except (OSError, ValueError, KeyError) as error:
        return UrlModel(reason=f"The URL model could not be loaded ({type(error).__name__}).")


def download_dataset(folder):
    folder.mkdir(parents=True, exist_ok=True)
    for label, url in SOURCES.items():
        target = folder / f"{label}.json"
        if not target.exists():
            print(f"Downloading {label} URLs")
            with urllib.request.urlopen(url, timeout=120) as response:
                target.write_bytes(response.read())


def load_dataset(folder):
    """Deduplicate, then add a host-only copy of each host so that 'no path' is not a clue."""
    rows, seen = [], set()
    for label, name in enumerate(("legitimate", "phishing")):
        for raw in json.loads((folder / f"{name}.json").read_text(encoding="utf-8")):
            try:
                parsed = parse_url(raw)
                bare = parse_url("http://" + parsed.host)
            except InvalidUrl:
                continue
            for item in (parsed, bare):
                key = model_text(item)
                if key not in seen:
                    seen.add(key)
                    rows.append((item, label))
    return rows


def _matrix(rows):
    from scipy.sparse import csr_matrix, hstack

    text = _vectorizer().transform(model_text(parsed) for parsed, _ in rows)
    lexical = csr_matrix(np.array([lexical_features(parsed) for parsed, _ in rows]))
    return hstack([text, lexical], format="csr"), np.array([label for _, label in rows])


def _fit(matrix, labels):
    from sklearn.linear_model import LogisticRegression

    return LogisticRegression(C=4.0, max_iter=400, class_weight="balanced").fit(matrix, labels)


def train(folder, save=True):
    from sklearn.metrics import confusion_matrix, precision_recall_fscore_support, roc_auc_score

    rows = load_dataset(folder)
    # Split by registrable domain so no site appears in both training and test data.
    domains = sorted({parsed.registered_domain for parsed, _ in rows})
    random.Random(42).shuffle(domains)
    held_out = set(domains[: len(domains) // 5])
    matrix, labels = _matrix(rows)
    test_mask = np.array([parsed.registered_domain in held_out for parsed, _ in rows])
    model = _fit(matrix[~test_mask], labels[~test_mask])
    scores = model.predict_proba(matrix[test_mask])[:, 1]
    predicted = scores >= 0.5
    truth = labels[test_mask]
    precision, recall, f1, _ = precision_recall_fscore_support(truth, predicted, average="binary")
    tn, fp, fn, tp = (int(n) for n in confusion_matrix(truth, predicted).ravel())
    card = {
        "name": "Hashed character n-grams + lexical features, logistic regression",
        "samples": len(rows),
        "phishing_samples": int(labels.sum()),
        "test_samples": int(test_mask.sum()),
        "split": "80/20 by registrable domain, seed 42",
        "accuracy": round(float((predicted == truth).mean()), 4),
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1": round(float(f1), 4),
        "roc_auc": round(float(roc_auc_score(truth, scores)), 4),
        "false_positive_rate": round(fp / (fp + tn), 4),
        "confusion": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "source": "github.com/ebubekirbbr/pdd (public phishing URL dataset)",
    }
    if save:
        MODEL_PATH.parent.mkdir(exist_ok=True)
        np.savez_compressed(
            MODEL_PATH, coef=model.coef_[0].astype(np.float32),
            intercept=np.float64(model.intercept_[0]),
        )
        CARD_PATH.write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
    return card


def live_check():
    """Measure recall on phishing links that are being reported right now."""
    from datetime import date

    from security.threat_feeds import FEEDS

    with urllib.request.urlopen(FEEDS["openphish"]["url"], timeout=60) as response:
        lines = response.read().decode("utf-8", "replace").split()
    model, scores = load_url_model(), []
    for line in lines:
        try:
            scores.append(model.predict(parse_url(line))["probability"])
        except InvalidUrl:
            continue
    if not scores:
        raise SystemExit("The live feed returned no usable links.")
    found = sum(score >= 0.5 for score in scores)
    model.card["live_check"] = (
        f"{found} of {len(scores)} links in the OpenPhish feed of {date.today():%d %B %Y} "
        f"({found / len(scores):.0%})"
    )
    CARD_PATH.write_text(json.dumps(model.card, indent=2) + "\n", encoding="utf-8")
    return model.card["live_check"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Download data and train the URL model.")
    parser.add_argument("--data", type=Path, default=PROJECT_ROOT / "instance" / "url-dataset")
    parser.add_argument("--live-check", action="store_true",
                        help="only test the saved model on today's phishing feed")
    arguments = parser.parse_args()
    if arguments.live_check:
        print(live_check())
        raise SystemExit
    download_dataset(arguments.data)
    print(json.dumps(train(arguments.data), indent=2))
