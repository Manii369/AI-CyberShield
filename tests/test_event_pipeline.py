import json
import os
import tempfile
import unittest
from pathlib import Path

from app import create_app
from database import get_db, init_db
from repositories import (
    create_organization,
    get_membership,
    list_findings,
    update_finding_status,
)
from security.detection import RULE_VERSION
from security.event_service import MAX_METADATA_BYTES, record_event


class EventPipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "event-pipeline-test",
                "DATABASE": os.path.join(self.temp_dir.name, "events.sqlite3"),
                "ML_MODEL_PATH": os.path.join(self.temp_dir.name, "missing-model.joblib"),
            }
        )
        with self.app.app_context():
            init_db()
            self.db = get_db()
            self.membership = get_membership(self.db, 1, 1)
            self.organization_id = self.membership["organization_id"]

    def tearDown(self):
        self.temp_dir.cleanup()

    def record(self, **overrides):
        values = {
            "event_type": "request",
            "risk_level": "low",
            "detection_reason": "No suspicious patterns detected.",
            "action_taken": "allowed",
            "metadata": {"method": "GET", "path": "/dashboard"},
            "membership": self.membership,
            "user_id": 1,
        }
        values.update(overrides)
        with self.app.app_context():
            return record_event(get_db(), **values)

    def test_event_metadata_is_redacted_bounded_and_workspace_is_server_attributed(self):
        recorded = self.record(
            occurred_at="2026-11-28T10:00:00-05:00",
            metadata={
                "method": "POST",
                "path": "/search",
                "password": "do-not-store",
                "access_token": "private-token",
                "headers": "Authorization: Bearer abc.def",
                "organization_id": 999999,
            },
            provenance={"component": "request_guard", "cookie": "private-cookie"},
        )
        with self.app.app_context():
            row = get_db().execute(
                "SELECT * FROM security_events WHERE id = ?", (recorded.event_id,)
            ).fetchone()
        metadata = json.loads(row["request_summary"])
        provenance = json.loads(row["provenance"])
        self.assertEqual(recorded.organization_id, self.organization_id)
        self.assertEqual(row["organization_id"], self.organization_id)
        self.assertEqual(row["source"], "flask_app")
        self.assertIsNone(row["rule_version"])
        self.assertEqual(row["occurred_at"], "2026-11-28T15:00:00+00:00")
        self.assertEqual(metadata["password"], "[REDACTED]")
        self.assertEqual(metadata["access_token"], "[REDACTED]")
        self.assertNotIn("abc.def", metadata["headers"])
        self.assertEqual(metadata["organization_id"], "[REDACTED]")
        self.assertEqual(provenance["cookie"], "[REDACTED]")
        self.assertEqual(provenance["component"], "request_guard")
        self.assertNotIn("private-token", row["request_summary"])

        with self.assertRaisesRegex(ValueError, "4096-byte limit"):
            self.record(metadata={"payload": "x" * MAX_METADATA_BYTES})

    def test_invalid_event_fields_and_timestamp_are_rejected(self):
        invalid_events = (
            {"event_type": "Invalid Event"},
            {"risk_level": "critical"},
            {"action_taken": "executed"},
            {"source": "public_ingest"},
            {"occurred_at": "not-a-timestamp"},
            {"occurred_at": "2026-11-28T10:00:00"},
            {"metadata": {"value": object()}},
            {
                "source": "deterministic_rules",
                "rule_version": "unrecognized-rule",
            },
        )
        with self.app.app_context():
            before = get_db().execute(
                "SELECT COUNT(*) FROM security_events"
            ).fetchone()[0]
        for invalid in invalid_events:
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    self.record(**invalid)
        with self.app.app_context():
            after = get_db().execute(
                "SELECT COUNT(*) FROM security_events"
            ).fetchone()[0]
        self.assertEqual(before, after)

    def test_rule_events_create_deduplicated_findings_and_preserve_evidence(self):
        event = {
            "event_type": "sql_injection_attempt",
            "risk_level": "high",
            "detection_reason": (
                "Input matched a simulated SQL injection signature; no query was executed."
            ),
            "action_taken": "blocked",
            "metadata": {"method": "POST", "path": "/search", "status": 400},
            "source": "deterministic_rules",
            "rule_version": RULE_VERSION,
            "provenance": {"component": "request_guard"},
        }
        first = self.record(**event)
        second = self.record(**event)
        self.assertEqual(first.finding_id, second.finding_id)
        with self.app.app_context():
            findings = list_findings(get_db(), self.organization_id)
            history = get_db().execute(
                "SELECT COUNT(*) FROM finding_status_history WHERE finding_id = ?",
                (first.finding_id,),
            ).fetchone()[0]
            evidence = get_db().execute(
                "SELECT COUNT(*) FROM finding_evidence WHERE finding_id = ?",
                (first.finding_id,),
            ).fetchone()[0]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["status"], "open")
        self.assertEqual(findings[0]["evidence_count"], 2)
        self.assertEqual(history, 1)
        self.assertEqual(evidence, 2)

    def test_finding_status_history_and_ml_advisory_behavior(self):
        detected = self.record(
            event_type="xss_attempt",
            risk_level="high",
            detection_reason="Input matched a simulated XSS signature; it was not rendered or executed.",
            action_taken="blocked",
            source="deterministic_rules",
            rule_version=RULE_VERSION,
        )
        with self.app.app_context():
            finding = get_db().execute(
                "SELECT public_id FROM findings WHERE id = ?",
                (detected.finding_id,),
            ).fetchone()
            public_id = finding["public_id"]
            for status in ("acknowledged", "resolved"):
                update_finding_status(
                    get_db(), self.organization_id, public_id, status, 1
                )
            with self.assertRaisesRegex(ValueError, "cannot transition"):
                update_finding_status(
                    get_db(), self.organization_id, public_id, "acknowledged", 1
                )
            update_finding_status(
                get_db(), self.organization_id, public_id, "open", 1
            )
            history_count = get_db().execute(
                "SELECT COUNT(*) FROM finding_status_history WHERE finding_id = ?",
                (detected.finding_id,),
            ).fetchone()[0]
            evidence_count = get_db().execute(
                "SELECT COUNT(*) FROM finding_evidence WHERE finding_id = ?",
                (detected.finding_id,),
            ).fetchone()[0]
        self.assertEqual(history_count, 4)
        self.assertEqual(evidence_count, 1)

        advisory = self.record(
            event_type="ml_advisory_prediction",
            risk_level="low",
            detection_reason="Local model output is advisory only.",
            action_taken="allowed",
            source="ml_advisory",
            metadata={
                "sample_id": "sqli_or",
                "predicted_class": "sqli_like",
                "model_available": True,
            },
            provenance={"model_role": "advisory_only"},
        )
        self.assertIsNone(advisory.finding_id)

    def test_membership_is_revalidated_before_workspace_attribution(self):
        with self.app.app_context():
            other_org_id = create_organization(
                get_db(), "Separate Workspace", 1, "developer"
            )
        with self.assertRaisesRegex(ValueError, "not authorized"):
            self.record(
                membership={"organization_id": other_org_id},
                user_id=2,
            )


if __name__ == "__main__":
    unittest.main()
