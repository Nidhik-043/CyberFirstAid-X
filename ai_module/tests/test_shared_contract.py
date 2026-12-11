"""Member 3 contract validation and existing scanner compatibility."""

import json
import unittest
from pathlib import Path

from pydantic import ValidationError

from backend.contracts import (
    BackupVerification,
    EvidenceAuditEvent,
    EvidenceIntegrityVerification,
    RansomwareBehaviourEvent,
    SafeRestorationResult,
    detection_result_adapter,
)


CONTRACT_GUIDE = (
    Path(__file__).resolve().parents[2]
    / "docs" / "member3" / "SHARED_INTEGRATION_CONTRACT.md"
)


class SharedContractTests(unittest.TestCase):
    def setUp(self):
        examples = CONTRACT_GUIDE.read_text(encoding="utf-8").split("```json\n", 1)[1]
        self.examples = json.loads(examples.split("\n```", 1)[0])
        self.url = self.examples["url_phishing"]

    def test_documented_examples_validate_and_round_trip(self):
        models = {
            "evidence_integrity": EvidenceIntegrityVerification,
            "backup_restoration": SafeRestorationResult,
        }
        for name, payload in self.examples.items():
            with self.subTest(name=name):
                if name in models:
                    model = models[name]
                    result = model.model_validate(payload)
                    self.assertEqual(model.model_validate_json(result.model_dump_json()), result)
                else:
                    result = detection_result_adapter.validate_python(payload)
                    self.assertEqual(
                        detection_result_adapter.validate_json(result.model_dump_json()),
                        result,
                    )

    def test_missing_required_fields(self):
        for key in (
            "schema_version", "result_id", "idempotency_key", "detector", "category",
            "mode", "status", "observed_at", "analyzed_at", "subject", "verdict",
        ):
            with self.subTest(field=key), self.assertRaises(ValidationError):
                detection_result_adapter.validate_python(
                    {name: value for name, value in self.url.items() if name != key}
                )

    def test_invalid_enums_ids_timestamps_and_unknown_fields(self):
        for changes in (
            {"schema_version": "2.0"}, {"category": "unknown"},
            {"verdict": "probable"}, {"status": "finished"},
            {"incident_id": 0}, {"incident_id": "1"},
            {"result_id": "../file"}, {"idempotency_key": "token\n"},
            {"observed_at": 1}, {"observed_at": "2026-12-11T09:00:00"},
            {"observed_at": "2026-12-11T09:00:00+05:30"},
            {"analyzed_at": "2026-12-11T08:00:00Z"},
            {"subject": {"kind": "message", "reference_id": "message-01"}},
            {"subject": {"kind": "url", "reference_id": "https://example.invalid"}},
            {"raw_url": "https://example.invalid"}, {"mode": "other"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                detection_result_adapter.validate_python(self.url | changes)

    def test_score_bounds_and_severity(self):
        risk = self.url["detector_risk"]
        for overrides in (
            {"score": -1}, {"score": 101}, {"score": "45"}, {"score": True},
            {"score": 45.5}, {"severity": "high"}, {"policy_id": "custom"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ValidationError):
                detection_result_adapter.validate_python(
                    self.url | {"detector_risk": risk | overrides}
                )
        for score, severity in ((0, "low"), (29, "low"), (30, "medium"), (59, "medium"),
                                (60, "high"), (84, "high"), (85, "critical"), (100, "critical")):
            with self.subTest(score=score):
                detection_result_adapter.validate_python(
                    self.url | {"detector_risk": risk | {"score": score, "severity": severity}}
                )

    def test_confidence_is_optional_bounded_and_finite(self):
        for confidence in (-0.01, 1.01, "0.8", True, float("nan"), float("inf")):
            with self.subTest(confidence=confidence), self.assertRaises(ValidationError):
                detection_result_adapter.validate_python(self.url | {"confidence": confidence})
        for confidence in (0.0, 1.0, None):
            with self.subTest(confidence=confidence):
                result = detection_result_adapter.validate_python(self.url | {"confidence": confidence})
                self.assertEqual(result.confidence, confidence)

    def test_simulation_provenance_is_mandatory_and_exclusive(self):
        simulated = dict(self.examples["simulated_ransomware"])
        del simulated["simulation_id"]
        for payload in (simulated, self.url | {"simulation_id": "unexpected"}):
            with self.assertRaises(ValidationError):
                detection_result_adapter.validate_python(payload)

    def test_partial_and_failed_results(self):
        partial = self.examples["partial_detection"]
        result = detection_result_adapter.validate_python(partial)
        self.assertIsNone(result.detector_risk)
        self.assertIsNone(result.confidence)
        failed = partial | {"status": "failed"}
        self.assertEqual(detection_result_adapter.validate_python(failed).status, "failed")
        for payload in (
            partial | {"limitations": []}, failed | {"limitations": []},
            failed | {"verdict": "benign"}, failed | {"confidence": 0.5},
            failed | {"detector_risk": self.url["detector_risk"]},
        ):
            with self.assertRaises(ValidationError):
                detection_result_adapter.validate_python(payload)

    def test_digest_format_evidence_links_and_integrity(self):
        evidence = self.url["evidence"][0]
        for digest in ("ABC", "X" * 64, "A" * 64, "a" * 63, "a" * 64 + "\n"):
            with self.subTest(digest=digest), self.assertRaises(ValidationError):
                detection_result_adapter.validate_python(
                    self.url | {"evidence": [evidence | {"sha256": digest}]}
                )
        for references in ([], [evidence, evidence], [evidence | {"evidence_id": "bad/path"}]):
            with self.assertRaises(ValidationError):
                detection_result_adapter.validate_python(self.url | {"evidence": references})
        verification = self.examples["evidence_integrity"]
        with self.assertRaises(ValidationError):
            EvidenceIntegrityVerification.model_validate(
                verification | {"observed_sha256": "b" * 64}
            )

    def test_backup_phase_and_restoration_completion(self):
        restoration = self.examples["backup_restoration"]
        verification = restoration["verification"]
        with self.assertRaises(ValidationError):
            BackupVerification.model_validate(verification | {"observed_sha256": None})
        for changes in (
            {"verification": None}, {"restored_copy_id": None},
            {"verification": verification | {"phase": "backup", "restored_copy_id": None}},
            {"verification": verification | {"restored_copy_id": "different-copy"}},
            {"verification": verification | {"backup_id": "different-backup"}},
            {"verification": verification | {"observed_sha256": "b" * 64, "status": "mismatch"}},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                SafeRestorationResult.model_validate(restoration | changes)

    def test_audit_and_behaviour_events(self):
        audit = {
            "schema_version": "1.0", "event_id": "audit-1", "evidence_id": "vault-1",
            "event": "upload", "status": "success", "occurred_at": self.url["observed_at"],
        }
        self.assertEqual(EvidenceAuditEvent.model_validate(audit).event, "upload")
        with self.assertRaises(ValidationError):
            EvidenceAuditEvent.model_validate(audit | {"status": "modified"})
        event = {
            "schema_version": "1.0", "event_id": "fixture-event", "run_id": "fixture-run",
            "asset_id": "fixture-asset", "signal_code": "SYNTHETIC_BEHAVIOUR_ALERT",
            "mode": "simulated", "simulation_id": "scenario-001",
            "observed_at": self.url["observed_at"],
        }
        self.assertEqual(RansomwareBehaviourEvent.model_validate(event).simulation_id, "scenario-001")
        with self.assertRaises(ValidationError):
            RansomwareBehaviourEvent.model_validate(event | {"simulation_id": None})

    def test_existing_url_detector_can_be_adapted_without_changing_response(self):
        from backend.phishing_api import PhishingRequest, analyze_url

        legacy = analyze_url(PhishingRequest(url="https://example.invalid"))
        self.assertEqual(legacy["classification"], legacy["verdict"])
        self.assertFalse(legacy["live_verification"])
        score = legacy["risk_score"]
        severity = (
            "critical" if score >= 85 else "high" if score >= 60
            else "medium" if score >= 30 else "low"
        )
        verdicts = {
            "Known Phishing Threat": "malicious", "High Risk": "suspicious",
            "Suspicious": "suspicious", "Recognized Official Domain": "benign",
            "Low Risk": "benign", "Unverified": "inconclusive",
        }
        result = detection_result_adapter.validate_python(self.url | {
            "verdict": verdicts[legacy["classification"]],
            "detector": self.url["detector"] | {"version": legacy["engine_version"]},
            "detector_risk": {"policy_id": "cfa_severity_v1", "score": score, "severity": severity},
        })
        self.assertEqual(result.detector_risk.score, legacy["risk_score"])
        self.assertNotIn("schema_version", legacy)
        self.assertIsNone(result.confidence)
