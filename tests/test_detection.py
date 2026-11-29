import unittest

from security.detection import RULE_VERSION, inspect_text


class DetectionRegressionTests(unittest.TestCase):
    def test_benign_samples_do_not_match_deterministic_rules(self):
        samples = (
            "Find security best practices for a small business.",
            "The application supports a UNION of teams in one workspace.",
            "Show the script section in the documentation.",
            "Search for a password policy without submitting credentials.",
        )
        for sample in samples:
            with self.subTest(sample=sample):
                self.assertIsNone(inspect_text(sample))

    def test_malicious_looking_samples_match_versioned_rules(self):
        samples = (
            ("' OR '1'='1", "sql_injection_attempt"),
            ("UNION SELECT username FROM users", "sql_injection_attempt"),
            ("<script>alert(1)</script>", "xss_attempt"),
            ("javascript:alert(1)", "xss_attempt"),
        )
        self.assertEqual(RULE_VERSION, "web-rules-v1")
        for sample, expected_type in samples:
            with self.subTest(sample=sample):
                finding = inspect_text(sample)
                self.assertIsNotNone(finding)
                self.assertEqual(finding[0], expected_type)
                self.assertEqual(finding[1], "high")


if __name__ == "__main__":
    unittest.main()
