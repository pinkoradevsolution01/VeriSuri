import csv
import tempfile
import unittest
from pathlib import Path

from backend.app.services.detector import build_assessment
from backend.app.services.detector import HybridDetector
from backend.evaluate import release_failures
from backend.validation import DatasetValidationError, load_permissioned_rows, load_unknown_link_evaluation_rows


class SafetyPolicyTests(unittest.TestCase):
    def test_unknown_result_remains_cautionary(self):
        result = build_assessment(0, [], "verisuri-rules-v1", "rule-engine", "message")
        self.assertEqual(result.level.value, "medium")
        self.assertIn("Use caution", result.verdict)
        self.assertEqual(result.evidence_confidence, "limited")
        self.assertTrue(result.verification_required)

    def test_confirmed_report_match_is_high_confidence_evidence(self):
        result = build_assessment(80, ["Matched 2 confirmed community report(s)"], "verisuri-rules-v1", "supabase-report-matching", "report")
        self.assertEqual(result.evidence_confidence, "high")
        self.assertIn("High-confidence", result.verdict)

    def test_external_report_is_moderate_not_confirmed_evidence(self):
        result = build_assessment(40, ["External source reported this URL as suspicious; pending independent verification (PhishTank)"], "verisuri-rules-v1", "external-reported-source", "link")
        self.assertEqual(result.level.value, "medium")
        self.assertEqual(result.evidence_confidence, "moderate")
        self.assertEqual(result.verdict, "Use caution")

    def test_training_row_requires_moderation_reference(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "candidate.csv"
            with path.open("w", encoding="utf-8", newline="") as source:
                writer = csv.DictWriter(source, fieldnames=["text", "label", "language", "scam_type", "source", "consent_reference", "moderation_reference"])
                writer.writeheader()
                writer.writerow({"text": "This is a sufficiently long legitimate notice", "label": "0", "language": "en", "scam_type": "legitimate", "source": "permissioned", "consent_reference": "consent-1", "moderation_reference": ""})
            with self.assertRaises(DatasetValidationError):
                load_permissioned_rows(path, minimum_rows=1, minimum_per_language=0, minimum_per_class_language=0, minimum_per_scam_type=0)

    def test_unknown_link_evaluation_must_be_independent(self):
        rows = [{"text": "Check https://example.test before paying", "label": "1", "language": "en", "scam_type": "phishing", "source": "approved-source", "consent_reference": "consent-1", "moderation_reference": "moderation-1"}]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "unknown.csv"
            with path.open("w", encoding="utf-8", newline="") as source:
                writer = csv.DictWriter(source, fieldnames=["text", "label", "language", "scam_type", "source", "consent_reference", "moderation_reference"])
                writer.writeheader(); writer.writerow(rows[0])
            with self.assertRaises(DatasetValidationError):
                load_unknown_link_evaluation_rows(path, rows, minimum_rows=1, minimum_per_language=0, minimum_per_class_language=0)

    def test_release_requires_unknown_link_evaluation(self):
        metrics = {
            "version": "verisuri-hybrid-v1", "dataset_validation": {"production_eligible": True}, "test_rows": 60,
            "evaluation_protocol": {"holdout_digest": "digest"}, "f1": .9, "recall": .9, "precision": .9, "false_positive_rate": .01,
            "by_language": {language: {"test_rows": 10, "f1": .9, "recall": .9, "precision": .9, "false_positive_rate": .01} for language in ("en", "fil", "taglish")},
            "by_scam_type": {name: {"scam_test_rows": 10, "recall": .9, "precision": .9, "false_positive_rate": .01} for name in ("phishing", "impersonation", "investment", "marketplace", "job", "loan", "delivery", "romance", "other")},
        }
        self.assertIn("independent unknown-link evaluation is missing", release_failures(metrics, min_f1=.8, min_recall=.85, min_precision=.8, max_false_positive_rate=.1))

    def test_unapproved_model_has_no_published_performance_claim(self):
        summary = HybridDetector().public_evaluation_summary()
        if not summary["available"]:
            self.assertIn("No approved text model", summary["message"])


if __name__ == "__main__":
    unittest.main()
