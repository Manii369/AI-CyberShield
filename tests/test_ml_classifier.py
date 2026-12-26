import tempfile
import unittest
from pathlib import Path

from security.ml_classifier import (
    DATASET_PATH,
    LABELS,
    LocalTextClassifier,
    get_demo_samples,
    load_classifier,
    load_synthetic_samples,
    train_and_evaluate,
)


class BrokenModel:
    classes_ = ("benign", "sqli_like", "xss_like")

    def predict(self, _samples):
        raise ValueError("synthetic inference failure")

    def predict_proba(self, _samples):
        raise AssertionError("probability inference should not follow failed prediction")


class ModelClassifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.model_path = Path(cls.temp_dir.name) / "local-model.joblib"
        cls.metrics = train_and_evaluate(model_path=cls.model_path)
        cls.classifier = load_classifier(cls.model_path)

    @classmethod
    def tearDownClass(cls):
        cls.temp_dir.cleanup()

    def test_synthetic_dataset_is_balanced_unique_and_documented_by_labels(self):
        samples = load_synthetic_samples(DATASET_PATH)
        self.assertEqual(len(samples), 180)
        self.assertEqual({sample.label for sample in samples}, set(LABELS))
        self.assertEqual(len({sample.text for sample in samples}), len(samples))

    def test_training_produces_real_holdout_metrics_and_loadable_model(self):
        self.assertTrue(self.model_path.is_file())
        self.assertEqual(self.metrics["test_samples"], 45)
        self.assertEqual(
            self.metrics["test_support_by_class"],
            {"benign": 15, "sqli_like": 15, "xss_like": 15},
        )
        self.assertTrue(0.0 <= self.metrics["accuracy"] <= 1.0)
        self.assertTrue(0.0 <= self.metrics["macro_f1"] <= 1.0)
        self.assertTrue(self.classifier.status.available)

    def test_examples_are_classified_with_genuine_probabilities(self):
        expected = {
            "benign_search": "benign",
            "sqli_or": "sqli_like",
            "xss_script": "xss_like",
        }
        for sample in get_demo_samples():
            with self.subTest(sample=sample.sample_id):
                result = self.classifier.predict(sample.text)
                self.assertTrue(result.available)
                self.assertEqual(result.predicted_class, expected[sample.sample_id])
                self.assertEqual(set(result.probabilities), set(LABELS))
                self.assertAlmostEqual(sum(result.probabilities.values()), 1.0, places=6)
                self.assertTrue(
                    all(0.0 <= probability <= 1.0
                        for probability in result.probabilities.values())
                )

    def test_missing_or_invalid_model_is_reported_as_unavailable(self):
        missing = load_classifier(Path(self.temp_dir.name) / "missing.joblib")
        self.assertFalse(missing.status.available)
        result = missing.predict("GET /search?q=security")
        self.assertFalse(result.available)
        self.assertIsNone(result.predicted_class)
        self.assertEqual(result.probabilities, {})
        self.assertIn("missing", result.reason)

        invalid_path = Path(self.temp_dir.name) / "invalid.joblib"
        invalid_path.write_text("not a model", encoding="utf-8")
        invalid = load_classifier(invalid_path)
        self.assertFalse(invalid.status.available)
        self.assertFalse(invalid.predict("GET /search?q=security").available)

    def test_prediction_failure_is_safely_reported(self):
        result = LocalTextClassifier(BrokenModel()).predict("GET /search?q=security")
        self.assertFalse(result.available)
        self.assertIsNone(result.predicted_class)
        self.assertEqual(result.probabilities, {})
        self.assertEqual(result.reason, "Model prediction failed (ValueError).")

    def test_input_length_is_bounded(self):
        with self.assertRaises(ValueError):
            self.classifier.predict("x" * 513)


if __name__ == "__main__":
    unittest.main()
