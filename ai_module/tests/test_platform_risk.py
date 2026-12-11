"""Platform risk policy and database integration tests."""

import json
import unittest

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.database import build_engine
from backend.migrations import migrate
from backend.platform_repository import RepositoryError
from backend.risk_engine import (
    PlatformRiskAssessment,
    assess_platform_risk,
)
from backend.risk_policy import severity_for_score
from backend.risk_service import PlatformRiskService
from backend.threat_intelligence import UnifiedThreatIntelligence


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


class RiskEngineTests(unittest.TestCase):

    def setUp(self):
        self.payload = deepcopy(EXAMPLES["url_phishing"])

    def make_payload(
        self,
        verdict="suspicious",
        score=50,
        confidence=0.90,
    ):
        payload = deepcopy(self.payload)

        payload.update({
            "verdict": verdict,
            "status": "completed",
            "limitations": [],
            "confidence": confidence,
            "detector_risk": (
                {
                    "score": score,
                    "severity": severity_for_score(score),
                    "policy_id": "cfa_severity_v1",
                }
                if score is not None else None
            ),
        })

        return payload

    def test_severity_boundaries(self):
        expected = {
            0: "low",
            29: "low",
            30: "medium",
            59: "medium",
            60: "high",
            84: "high",
            85: "critical",
            100: "critical",
            None: "unassessed",
        }

        for score, severity in expected.items():
            with self.subTest(score=score):
                self.assertEqual(
                    severity_for_score(score), severity
                )

    def test_invalid_scores(self):
        for score in (-1, 101, True, 30.5, "50"):
            with self.assertRaises(ValueError):
                severity_for_score(score)

    def test_low_risk(self):
        result = assess_platform_risk(
            self.make_payload("benign", 10)
        )
        self.assertEqual(result.severity, "low")

    def test_medium_risk(self):
        result = assess_platform_risk(
            self.make_payload("suspicious", 50)
        )
        self.assertEqual(result.severity, "medium")

    def test_high_risk(self):
        result = assess_platform_risk(
            self.make_payload("malicious", 80)
        )
        self.assertEqual(result.severity, "high")

    def test_critical_risk(self):
        result = assess_platform_risk(
            self.make_payload("malicious", 100)
        )
        self.assertEqual(result.severity, "critical")

    def test_weighted_calculation(self):
        result = assess_platform_risk(
            self.make_payload("suspicious", 70)
        )
        self.assertEqual(result.score, 58)

    def test_explanation_total(self):
        result = assess_platform_risk(
            self.make_payload("malicious", 20)
        )

        self.assertEqual(
            sum(item.contribution for item in result.factors),
            result.score,
        )

    def test_malicious_safety_floor(self):
        result = assess_platform_risk(
            self.make_payload("malicious", 0)
        )

        self.assertGreaterEqual(result.score, 60)
        self.assertTrue(result.needs_review)

    def test_missing_native_score(self):
        result = assess_platform_risk(
            self.make_payload("suspicious", None)
        )

        self.assertIsNone(result.detector_native_score)
        self.assertEqual(result.score, 50)
        self.assertTrue(result.needs_review)

    def test_failed_detection_unassessed(self):
        payload = deepcopy(EXAMPLES["partial_detection"])
        payload["status"] = "failed"

        result = assess_platform_risk(payload)

        self.assertIsNone(result.score)
        self.assertEqual(result.severity, "unassessed")
        self.assertTrue(result.needs_review)

    def test_inconclusive_unassessed(self):
        result = assess_platform_risk(
            self.make_payload("inconclusive", None)
        )

        self.assertIsNone(result.score)
        self.assertEqual(
            result.assessment_status,
            "insufficient_information",
        )

    def test_partial_detection_requires_review(self):
        payload = self.make_payload()
        payload["status"] = "partial"
        payload["limitations"] = ["CHECK_UNAVAILABLE"]

        result = assess_platform_risk(payload)

        self.assertTrue(result.needs_review)
        self.assertEqual(
            result.assessment_status, "provisional"
        )

    def test_low_confidence_requires_review(self):
        result = assess_platform_risk(
            self.make_payload(confidence=0.20)
        )

        self.assertIn(
            "LOW_DETECTOR_CONFIDENCE",
            result.review_reasons,
        )

    def test_confidence_not_used_as_risk(self):
        low = assess_platform_risk(
            self.make_payload(confidence=0.10)
        )

        high = assess_platform_risk(
            self.make_payload(confidence=0.99)
        )

        self.assertEqual(low.score, high.score)

    def test_unknown_confidence_preserved(self):
        result = assess_platform_risk(
            self.make_payload(confidence=None)
        )

        self.assertIsNone(result.detector_confidence)
        self.assertTrue(result.needs_review)

    def test_conflicting_detector_signals(self):
        result = assess_platform_risk(
            self.make_payload("benign", 90)
        )

        self.assertIn(
            "CONFLICTING_DETECTOR_SIGNALS",
            result.review_reasons,
        )

    def test_duplicate_indicators_do_not_inflate_risk(self):
        payload = self.make_payload()

        original = assess_platform_risk(payload)

        payload["indicators"] = (
            payload["indicators"] * 10
        )

        repeated = assess_platform_risk(payload)

        self.assertEqual(original.score, repeated.score)
        self.assertEqual(
            original.indicator_codes,
            repeated.indicator_codes,
        )

    def test_evidence_references_preserved(self):
        result = assess_platform_risk(self.payload)

        self.assertEqual(
            set(result.evidence_ids),
            {
                item["evidence_id"]
                for item in self.payload["evidence"]
            },
        )

    def test_all_four_categories(self):
        categories = set()

        for payload in EXAMPLES.values():
            if payload.get("category") in {
                "phishing", "email", "malware", "ransomware"
            }:
                result = assess_platform_risk(payload)
                categories.add(result.category)

        self.assertEqual(
            categories,
            {"phishing", "email", "malware", "ransomware"},
        )

    def test_simulation_preserved(self):
        result = assess_platform_risk(
            EXAMPLES["simulated_ransomware"]
        )

        self.assertEqual(result.mode, "simulated")
        self.assertIsNotNone(result.simulation_id)
        self.assertIn(
            "Simulation only.",
            result.recommendations[0],
        )

    def test_deterministic_result(self):
        first = assess_platform_risk(self.payload)
        second = assess_platform_risk(self.payload)

        self.assertEqual(first, second)

    def test_input_not_modified(self):
        original = deepcopy(self.payload)

        assess_platform_risk(self.payload)

        self.assertEqual(original, self.payload)

    def test_json_roundtrip(self):
        result = assess_platform_risk(self.payload)

        restored = PlatformRiskAssessment.model_validate_json(
            result.model_dump_json()
        )

        self.assertEqual(result, restored)

    def test_policy_version(self):
        result = assess_platform_risk(self.payload)

        self.assertEqual(
            result.policy_id, "cfa_platform_risk_v1"
        )

        self.assertEqual(result.policy_version, "1.0")


class RiskServiceTests(unittest.TestCase):

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        path = Path(directory.name) / "risk-test.db"

        self.engine = build_engine(
            f"sqlite:///{path.as_posix()}"
        )

        self.addCleanup(self.engine.dispose)

        migrate(self.engine)

        self.intelligence = UnifiedThreatIntelligence(
            self.engine
        )

        self.risk = PlatformRiskService(self.engine)

        self.actual = deepcopy(EXAMPLES["url_phishing"])

        self.simulated = deepcopy(
            EXAMPLES["simulated_ransomware"]
        )

    def query(self, **changes):
        return {
            "schema_version": "1.0",
            "mode": "actual",
            **changes,
        }

    def test_assess_stored_result(self):
        self.intelligence.ingest(
            self.actual, authorize=allow
        )

        result = self.risk.assess_result(
            self.actual["result_id"],
            mode="actual",
            authorize=allow,
        )

        self.assertEqual(
            result["result_id"],
            self.actual["result_id"],
        )

        self.assertIn("severity", result)
        self.assertIn("factors", result)

    def test_missing_result(self):
        with self.assertRaisesRegex(
            RepositoryError, "detection_not_found"
        ):
            self.risk.assess_result(
                "missing-result",
                mode="actual",
                authorize=allow,
            )

    def test_authorization_required(self):
        self.intelligence.ingest(
            self.actual, authorize=allow
        )

        with self.assertRaisesRegex(
            RepositoryError, "forbidden"
        ):
            self.risk.assess_result(
                self.actual["result_id"],
                mode="actual",
                authorize=deny,
            )

        with self.assertRaisesRegex(
            RepositoryError, "forbidden"
        ):
            self.risk.summarize(
                self.query(), authorize=deny
            )

        with self.assertRaisesRegex(
            RepositoryError, "forbidden"
        ):
            self.risk.list_assessments(
                self.query(), authorize=deny
            )

    def test_actual_simulated_isolation(self):
        self.intelligence.ingest(
            self.actual, authorize=allow
        )

        self.intelligence.ingest(
            self.simulated, authorize=allow
        )

        actual = self.risk.summarize(
            self.query(), authorize=allow
        )

        simulated = self.risk.summarize(
            self.query(
                mode="simulated",
                simulation_id=self.simulated["simulation_id"],
            ),
            authorize=allow,
        )

        self.assertEqual(actual["total_findings"], 1)
        self.assertEqual(simulated["total_findings"], 1)

        with self.assertRaisesRegex(
            RepositoryError, "detection_not_found"
        ):
            self.risk.assess_result(
                self.simulated["result_id"],
                mode="actual",
                authorize=allow,
            )

    def test_empty_summary(self):
        result = self.risk.summarize(
            self.query(), authorize=allow
        )

        self.assertEqual(result["total_findings"], 0)
        self.assertIsNone(result["average_finding_score"])
        self.assertIsNone(result["highest_finding_score"])

    def test_summary_counts(self):
        self.intelligence.ingest(
            self.actual, authorize=allow
        )

        result = self.risk.summarize(
            self.query(), authorize=allow
        )

        self.assertEqual(
            sum(result["by_severity"].values()), 1
        )

        self.assertFalse(
            result["incident_risk_calculated"]
        )

    def test_filtered_assessments(self):
        self.intelligence.ingest(
            self.actual, authorize=allow
        )

        result = self.risk.list_assessments(
            self.query(category="phishing"),
            authorize=allow,
        )

        self.assertEqual(result["total"], 1)

        result = self.risk.list_assessments(
            self.query(category="malware"),
            authorize=allow,
        )

        self.assertEqual(result["total"], 0)

    def test_paginated_assessments(self):
        self.intelligence.ingest(
            self.actual, authorize=allow
        )

        self.intelligence.ingest(
            self.actual | {
                "result_id": "risk-second-result",
                "idempotency_key": "risk-second-key",
            },
            authorize=allow,
        )

        first = self.risk.list_assessments(
            self.query(limit=1), authorize=allow
        )

        second = self.risk.list_assessments(
            self.query(limit=1, offset=1),
            authorize=allow,
        )

        self.assertEqual(first["total"], 2)
        self.assertEqual(len(first["results"]), 1)

        self.assertNotEqual(
            first["results"][0]["result_id"],
            second["results"][0]["result_id"],
        )

    def test_invalid_simulation_scope(self):
        with self.assertRaisesRegex(
            RepositoryError, "invalid_payload"
        ):
            self.risk.summarize(
                self.query(mode="simulated"),
                authorize=allow,
            )

    def test_assessment_does_not_change_stored_detection(self):
        self.intelligence.ingest(
            self.actual, authorize=allow
        )

        before = self.intelligence.get_result(
            self.actual["result_id"],
            mode="actual",
            authorize=allow,
        )

        self.risk.assess_result(
            self.actual["result_id"],
            mode="actual",
            authorize=allow,
        )

        after = self.intelligence.get_result(
            self.actual["result_id"],
            mode="actual",
            authorize=allow,
        )

        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()