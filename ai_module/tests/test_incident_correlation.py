"""Incident correlation and risk aggregation regression tests."""

import json
import unittest

from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.contracts import detection_result_adapter

from backend.database import build_engine
from backend.migrations import migrate

from backend.platform_repository import RepositoryError

from backend.threat_intelligence import UnifiedThreatIntelligence

from backend.correlation_engine import (
    correlate_findings,
    aggregate_incident_risk,
)

from backend.correlation_service import IncidentCorrelationService

from backend.risk_engine import assess_platform_risk


ROOT = Path(__file__).resolve().parents[2]

GUIDE = ROOT / "docs/member3/SHARED_INTEGRATION_CONTRACT.md"

EXAMPLES = json.loads(
    GUIDE.read_text(encoding="utf-8")
    .split("```json\n", 1)[1]
    .split("\n```", 1)[0]
)


def allow():
    return True


def deny():
    return False


def url_pair():
    first = deepcopy(EXAMPLES["url_phishing"])

    first["incident_id"] = None

    second = deepcopy(first)

    second["result_id"] = "correlation-second-result"
    second["idempotency_key"] = "correlation-second-key"

    return first, second


class CorrelationEngineTests(unittest.TestCase):

    def setUp(self):
        self.first, self.second = url_pair()

    def test_same_subject_candidate(self):
        result = correlate_findings(
            self.first, self.second
        )

        self.assertEqual(result["status"], "candidate")

        self.assertIn(
            "SAME_SUBJECT_REFERENCE",
            result["reason_codes"],
        )

        self.assertTrue(result["needs_review"])

    def test_duplicate_result(self):
        result = correlate_findings(
            self.first, self.first
        )

        self.assertEqual(result["status"], "duplicate")

    def test_existing_incident_link(self):
        self.first["incident_id"] = 1
        self.second["incident_id"] = 1

        result = correlate_findings(
            self.first, self.second
        )

        self.assertEqual(
            result["status"], "already_linked"
        )

    def test_conflicting_incident_ids(self):
        self.first["incident_id"] = 1
        self.second["incident_id"] = 2

        result = correlate_findings(
            self.first, self.second
        )

        self.assertEqual(result["status"], "conflict")

        self.assertFalse(
            result["automatic_merge_performed"]
        )

    def test_actual_simulated_exclusion(self):
        result = correlate_findings(
            self.first,
            EXAMPLES["simulated_ransomware"],
        )

        self.assertEqual(result["status"], "excluded")

    def test_different_simulation_exclusion(self):
        first = deepcopy(EXAMPLES["simulated_ransomware"])
        second = deepcopy(first)

        second["simulation_id"] = "another-scenario"
        second["result_id"] = "another-sim-result"
        second["idempotency_key"] = "another-sim-key"

        result = correlate_findings(first, second)

        self.assertEqual(result["status"], "excluded")

    def test_outside_time_window(self):
        parsed = detection_result_adapter.validate_python(
            self.first
        )

        later = parsed.observed_at + timedelta(hours=3)

        self.second["observed_at"] = later.isoformat()
        self.second["analyzed_at"] = (
            later + timedelta(seconds=10)
        ).isoformat()

        result = correlate_findings(
            self.first, self.second
        )

        self.assertEqual(result["status"], "unrelated")

        self.assertIn(
            "OUTSIDE_TIME_WINDOW",
            result["reason_codes"],
        )

    def test_time_window_boundary(self):
        parsed = detection_result_adapter.validate_python(
            self.first
        )

        later = parsed.observed_at + timedelta(hours=1)

        self.second["observed_at"] = later.isoformat()
        self.second["analyzed_at"] = (
            later + timedelta(seconds=10)
        ).isoformat()

        result = correlate_findings(
            self.first, self.second
        )

        self.assertEqual(result["status"], "candidate")

    def test_time_alone_is_insufficient(self):
        self.second["subject"]["reference_id"] = (
            "different-subject"
        )

        self.first["subject"].pop("fingerprint", None)
        self.second["subject"].pop("fingerprint", None)

        self.first["indicators"] = []
        self.second["indicators"] = []

        self.first["evidence"] = []
        self.second["evidence"] = []

        result = correlate_findings(
            self.first, self.second
        )

        self.assertEqual(result["status"], "unrelated")

    def test_shared_evidence(self):
        self.second["subject"]["reference_id"] = (
            "different-subject"
        )

        result = correlate_findings(
            self.first, self.second
        )

        self.assertIn(
            "SHARED_EVIDENCE_REFERENCE",
            result["reason_codes"],
        )

    def test_failed_detection_not_linked(self):
        failed = deepcopy(EXAMPLES["partial_detection"])

        failed["status"] = "failed"
        failed["incident_id"] = None

        result = correlate_findings(
            self.first, failed
        )

        self.assertEqual(
            result["status"], "insufficient_information"
        )

    def test_no_automatic_merge(self):
        result = correlate_findings(
            self.first, self.second
        )

        self.assertFalse(
            result["automatic_merge_performed"]
        )

    def test_input_not_modified(self):
        original = deepcopy(self.first)

        correlate_findings(
            self.first, self.second
        )

        self.assertEqual(original, self.first)

    def test_deterministic_decision(self):
        first = correlate_findings(
            self.first, self.second
        )

        second = correlate_findings(
            self.first, self.second
        )

        self.assertEqual(first, second)

    def test_explanations_available(self):
        result = correlate_findings(
            self.first, self.second
        )

        self.assertEqual(
            len(result["reason_codes"]),
            len(result["explanations"]),
        )

    def test_incident_risk_maximum(self):
        self.first["incident_id"] = 1
        self.second["incident_id"] = 1

        result = aggregate_incident_risk([
            self.first, self.second
        ])

        expected = max(
            assess_platform_risk(self.first).score,
            assess_platform_risk(self.second).score,
        )

        self.assertEqual(result["score"], expected)
        self.assertEqual(result["total_findings"], 2)

    def test_duplicate_risk_not_inflated(self):
        self.first["incident_id"] = 1

        result = aggregate_incident_risk([
            self.first, self.first, self.first
        ])

        self.assertEqual(result["total_findings"], 1)

        self.assertEqual(
            result["duplicate_findings_removed"], 2
        )

        self.assertEqual(
            result["score"],
            assess_platform_risk(self.first).score,
        )

    def test_unlinked_findings_rejected(self):
        with self.assertRaisesRegex(
            ValueError, "unconfirmed_incident_membership"
        ):
            aggregate_incident_risk([
                self.first, self.second
            ])

    def test_mixed_incident_ids_rejected(self):
        self.first["incident_id"] = 1
        self.second["incident_id"] = 2

        with self.assertRaisesRegex(
            ValueError, "unconfirmed_incident_membership"
        ):
            aggregate_incident_risk([
                self.first, self.second
            ])

    def test_mixed_provenance_aggregation_rejected(self):
        self.first["incident_id"] = 1

        simulated = deepcopy(
            EXAMPLES["simulated_ransomware"]
        )

        simulated["incident_id"] = 1

        with self.assertRaisesRegex(
            ValueError, "mixed_incident_provenance"
        ):
            aggregate_incident_risk([
                self.first, simulated
            ])

    def test_empty_aggregation_rejected(self):
        with self.assertRaises(ValueError):
            aggregate_incident_risk([])

    def test_conflicting_duplicate_rejected(self):
        self.first["incident_id"] = 1

        second = deepcopy(self.first)
        second["verdict"] = "inconclusive"

        with self.assertRaisesRegex(
            ValueError, "conflicting_duplicate_result"
        ):
            aggregate_incident_risk([
                self.first, second
            ])


class CorrelationServiceTests(unittest.TestCase):

    def setUp(self):
        directory = TemporaryDirectory()

        self.addCleanup(directory.cleanup)

        path = Path(directory.name) / "correlation-test.db"

        self.engine = build_engine(
            f"sqlite:///{path.as_posix()}"
        )

        self.addCleanup(self.engine.dispose)

        migrate(self.engine)

        self.intelligence = UnifiedThreatIntelligence(
            self.engine
        )

        self.correlation = IncidentCorrelationService(
            self.engine
        )

        self.first, self.second = url_pair()

        self.intelligence.ingest(
            self.first, authorize=allow
        )

        self.intelligence.ingest(
            self.second, authorize=allow
        )

    def test_compare_stored_results(self):
        result = self.correlation.compare_results(
            self.first["result_id"],
            self.second["result_id"],
            mode="actual",
            authorize=allow,
        )

        self.assertEqual(result["status"], "candidate")

    def test_find_candidates(self):
        result = self.correlation.find_candidates(
            self.first["result_id"],
            mode="actual",
            authorize=allow,
        )

        self.assertEqual(result["total_matches"], 1)

        self.assertEqual(
            result["matches"][0]["second_result_id"],
            self.second["result_id"],
        )

    def test_authorization_required(self):
        with self.assertRaisesRegex(
            RepositoryError, "forbidden"
        ):
            self.correlation.find_candidates(
                self.first["result_id"],
                mode="actual",
                authorize=deny,
            )

    def test_missing_detection(self):
        with self.assertRaisesRegex(
            RepositoryError, "detection_not_found"
        ):
            self.correlation.find_candidates(
                "missing-result",
                mode="actual",
                authorize=allow,
            )

    def test_simulated_scope_isolation(self):
        simulated = deepcopy(
            EXAMPLES["simulated_ransomware"]
        )

        self.intelligence.ingest(
            simulated, authorize=allow
        )

        result = self.correlation.find_candidates(
            self.first["result_id"],
            mode="actual",
            authorize=allow,
        )

        self.assertEqual(result["total_matches"], 1)

        with self.assertRaisesRegex(
            RepositoryError, "detection_not_found"
        ):
            self.correlation.compare_results(
                self.first["result_id"],
                simulated["result_id"],
                mode="actual",
                authorize=allow,
            )

    def test_correlation_preserves_records(self):
        before = self.intelligence.get_result(
            self.first["result_id"],
            mode="actual",
            authorize=allow,
        )

        self.correlation.find_candidates(
            self.first["result_id"],
            mode="actual",
            authorize=allow,
        )

        after = self.intelligence.get_result(
            self.first["result_id"],
            mode="actual",
            authorize=allow,
        )

        self.assertEqual(before, after)

    def test_missing_incident_findings(self):
        with self.assertRaisesRegex(
            RepositoryError, "incident_findings_not_found"
        ):
            self.correlation.incident_summary(
                999999,
                mode="actual",
                authorize=allow,
            )

    def test_invalid_simulation_scope(self):
        with self.assertRaisesRegex(
            RepositoryError, "invalid_payload"
        ):
            self.correlation.find_candidates(
                self.first["result_id"],
                mode="simulated",
                authorize=allow,
            )


if __name__ == "__main__":
    unittest.main()