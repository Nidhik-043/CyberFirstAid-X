"""Unified intelligence tests using disposable databases."""

import json
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.database import build_engine
from backend.migrations import migrate
from backend.platform_repository import RepositoryError
from backend.threat_intelligence import UnifiedThreatIntelligence
from backend.intelligence_adapter import (
    adapt_legacy_url_result,
    normalize_detection,
)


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


class ThreatIntelligenceTests(unittest.TestCase):

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        path = Path(directory.name) / "intelligence.db"

        self.engine = build_engine(f"sqlite:///{path.as_posix()}")
        self.addCleanup(self.engine.dispose)

        migrate(self.engine)

        self.service = UnifiedThreatIntelligence(self.engine)
        self.url = deepcopy(EXAMPLES["url_phishing"])
        self.simulated = deepcopy(EXAMPLES["simulated_ransomware"])

    def query(self, **changes):
        return {
            "schema_version": "1.0",
            "mode": "actual",
            **changes,
        }

    def ingest(self, payload=None):
        return self.service.ingest(
            self.url if payload is None else payload,
            authorize=allow,
        )

    def test_single_ingestion(self):
        response = self.ingest()
        self.assertTrue(response["created"])
        self.assertEqual(response["status"], "accepted")
        self.assertEqual(
            response["result"]["result_id"],
            self.url["result_id"],
        )

    def test_all_four_categories(self):
        categories = set()

        for payload in EXAMPLES.values():
            if payload.get("category") in {
                "phishing", "email", "malware", "ransomware"
            }:
                result = self.ingest(deepcopy(payload))
                categories.add(result["result"]["category"])

        self.assertEqual(
            categories,
            {"phishing", "email", "malware", "ransomware"},
        )

    def test_duplicate_submission(self):
        self.ingest()
        retry = self.ingest()

        self.assertFalse(retry["created"])
        self.assertEqual(retry["status"], "duplicate")

        summary = self.service.summarize(
            self.query(), authorize=allow
        )
        self.assertEqual(summary["total_findings"], 1)

    def test_conflicting_retry(self):
        self.ingest()

        with self.assertRaises(RepositoryError):
            self.ingest(self.url | {"verdict": "inconclusive"})

    def test_invalid_payload(self):
        with self.assertRaisesRegex(
            RepositoryError, "invalid_payload"
        ):
            self.ingest(self.url | {"category": "invalid"})

    def test_unauthorized_ingestion(self):
        with self.assertRaisesRegex(
            RepositoryError, "forbidden"
        ):
            self.service.ingest(self.url, authorize=deny)

        summary = self.service.summarize(
            self.query(), authorize=allow
        )
        self.assertEqual(summary["total_findings"], 0)

    def test_unauthorized_reads(self):
        self.ingest()

        with self.assertRaisesRegex(
            RepositoryError, "forbidden"
        ):
            self.service.search(self.query(), authorize=deny)

        with self.assertRaisesRegex(
            RepositoryError, "forbidden"
        ):
            self.service.summarize(self.query(), authorize=deny)

        with self.assertRaisesRegex(
            RepositoryError, "forbidden"
        ):
            self.service.get_result(
                self.url["result_id"],
                mode="actual",
                authorize=deny,
            )

    def test_actual_simulated_separation(self):
        self.ingest()
        self.ingest(self.simulated)

        actual = self.service.summarize(
            self.query(), authorize=allow
        )

        simulated = self.service.summarize(
            self.query(
                mode="simulated",
                simulation_id=self.simulated["simulation_id"],
            ),
            authorize=allow,
        )

        self.assertEqual(actual["total_findings"], 1)
        self.assertEqual(simulated["total_findings"], 1)
        self.assertEqual(actual["by_category"]["ransomware"], 0)
        self.assertEqual(simulated["by_category"]["phishing"], 0)

    def test_simulation_scope_isolation(self):
        self.ingest(self.simulated)

        with self.assertRaisesRegex(
            RepositoryError, "detection_not_found"
        ):
            self.service.get_result(
                self.simulated["result_id"],
                mode="simulated",
                simulation_id="another-scenario",
                authorize=allow,
            )

    def test_missing_simulation_id(self):
        with self.assertRaisesRegex(
            RepositoryError, "invalid_payload"
        ):
            self.service.search(
                self.query(mode="simulated"),
                authorize=allow,
            )

    def test_filtered_search(self):
        self.ingest()

        matching = self.service.search(
            self.query(category="phishing"), authorize=allow
        )
        missing = self.service.search(
            self.query(category="malware"), authorize=allow
        )

        self.assertEqual(matching["total"], 1)
        self.assertEqual(missing["total"], 0)

    def test_pagination(self):
        self.ingest()

        self.ingest(self.url | {
            "result_id": "second-result",
            "idempotency_key": "second-key",
        })

        page = self.service.search(
            self.query(limit=1), authorize=allow
        )

        next_page = self.service.search(
            self.query(limit=1, offset=1), authorize=allow
        )

        self.assertEqual(page["total"], 2)
        self.assertEqual(len(page["results"]), 1)
        self.assertNotEqual(
            page["results"][0]["result_id"],
            next_page["results"][0]["result_id"],
        )

    def test_evidence_preservation(self):
        self.ingest()

        saved = self.service.get_result(
            self.url["result_id"],
            mode="actual",
            authorize=allow,
        )

        self.assertEqual(
            {item["evidence_id"] for item in saved["evidence"]},
            {item["evidence_id"] for item in self.url["evidence"]},
        )

        self.assertEqual(
            len(saved["indicators"]),
            len(self.url["indicators"]),
        )

    def test_unknown_scores_remain_unknown(self):
        partial = deepcopy(EXAMPLES["partial_detection"])
        self.ingest(partial)

        summary = self.service.summarize(
            self.query(mode=partial["mode"]),
            authorize=allow,
        )

        self.assertEqual(summary["native_score_available"], 0)
        self.assertEqual(summary["native_score_unavailable"], 1)
        self.assertFalse(summary["platform_risk_calculated"])

    def test_failed_detection(self):
        partial = deepcopy(EXAMPLES["partial_detection"])
        partial["status"] = "failed"
        result = self.ingest(partial)["result"]

        self.assertEqual(result["status"], "failed")
        self.assertIsNone(result["confidence"])
        self.assertIsNone(result["detector_risk"])

    def test_batch_duplicates(self):
        result = self.service.ingest_batch(
            [self.url, self.url], authorize=allow
        )

        self.assertEqual(result["created"], 1)
        self.assertEqual(result["duplicates"], 1)

    def test_batch_rollback(self):
        conflicting = self.url | {"verdict": "inconclusive"}

        with self.assertRaises(RepositoryError):
            self.service.ingest_batch(
                [self.url, conflicting], authorize=allow
            )

        summary = self.service.summarize(
            self.query(), authorize=allow
        )
        self.assertEqual(summary["total_findings"], 0)

    def test_mixed_batch_rejected(self):
        with self.assertRaisesRegex(
            RepositoryError, "mixed_provenance_batch"
        ):
            self.service.ingest_batch(
                [self.url, self.simulated], authorize=allow
            )

    def test_empty_batch_rejected(self):
        with self.assertRaisesRegex(
            RepositoryError, "invalid_batch_size"
        ):
            self.service.ingest_batch([], authorize=allow)

    def test_oversized_batch_rejected(self):
        with self.assertRaisesRegex(
            RepositoryError, "invalid_batch_size"
        ):
            self.service.ingest_batch(
                [self.url] * 101, authorize=allow
            )

    def test_json_serialization(self):
        response = self.ingest()
        self.assertEqual(
            json.loads(json.dumps(response)),
            response,
        )

    def test_normalization_does_not_modify_input(self):
        original = deepcopy(self.url)
        normalize_detection(self.url)
        self.assertEqual(self.url, original)

    def test_legacy_url_adapter(self):
        legacy = {
            "classification": "Suspicious",
            "risk_score": 45,
            "engine_version": "4.0",
            "live_verification": False,
            "url": "https://example.invalid",
        }

        original = deepcopy(legacy)

        result = adapt_legacy_url_result(
            legacy,
            result_id="adapter-result",
            idempotency_key="adapter-key",
            run_id="adapter-run",
            subject_ref="opaque-subject",
            observed_at="2026-12-11T09:00:00Z",
            analyzed_at="2026-12-11T09:00:01Z",
            mode="actual",
        )

        self.assertEqual(result["verdict"], "suspicious")
        self.assertEqual(result["detector_risk"]["score"], 45)
        self.assertEqual(result["status"], "partial")
        self.assertIsNone(result["confidence"])
        self.assertNotIn("example.invalid", json.dumps(result))
        self.assertEqual(legacy, original)

        self.assertTrue(self.ingest(result)["created"])


if __name__ == "__main__":
    unittest.main()