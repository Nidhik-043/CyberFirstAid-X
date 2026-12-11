import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.database import build_engine, transaction
from backend.migrations import migrate
from backend.incident_management_service import IncidentManagementService
from backend.advanced_response_service import AdvancedResponseService
from backend.threat_intelligence import UnifiedThreatIntelligence
from backend.recovery_integration_service import RecoveryIntegrationService
from backend.platform_repository import (
    RepositoryError,
    store_restoration,
    store_backup_verification,
)
from backend.timeline_service import IncidentTimelineService
from backend.emergency.models import RecoveryPlan, RecoveryTask

from ai_module.tests.test_database_platform import EXAMPLES


ACTUAL = {
    "schema_version": "1.0",
    "mode": "actual",
    "simulation_id": None,
}

SIMULATED = {
    "schema_version": "1.0",
    "mode": "simulated",
    "simulation_id": "recovery-training",
}


def allow():
    return True


class RecoveryIntegrationTests(unittest.TestCase):

    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        path = Path(self.temp.name) / "recovery.db"

        self.engine = build_engine(f"sqlite:///{path.as_posix()}")
        self.addCleanup(self.engine.dispose)

        migrate(self.engine)

        self.incidents = IncidentManagementService(self.engine)
        self.response = AdvancedResponseService(self.engine)
        self.intelligence = UnifiedThreatIntelligence(self.engine)
        self.service = RecoveryIntegrationService(self.engine)

        self.incident_id = self.create_incident(ACTUAL)

    def create_incident(self, scope):
        return self.incidents.create({
            **scope,
            "category": "phishing",
            "title": "Synthetic recovery integration test",
        }, authorize=allow)["id"]

    def summary(self, incident_id=None, scope=ACTUAL):
        return self.service.get_summary(
            incident_id or self.incident_id,
            scope,
            authorize=allow,
        )

    def link_finding(self):
        payload = deepcopy(EXAMPLES["url_phishing"])
        payload["incident_id"] = None
        payload["verdict"] = "malicious"

        self.intelligence.ingest(payload, authorize=allow)

        self.incidents.assign(
            self.incident_id,
            {
                **ACTUAL,
                "result_id": payload["result_id"],
                "review_reference": "synthetic-recovery-review",
                "confirmed": True,
            },
            authorize=allow,
            verify_review=lambda *args: True,
        )

        return payload

    def restoration(self):
        payload = deepcopy(EXAMPLES["backup_restoration"])

        scope = {
            "schema_version": "1.0",
            "mode": payload["mode"],
            "simulation_id": payload["simulation_id"],
        }

        incident_id = self.create_incident(scope)
        payload["incident_id"] = incident_id

        with transaction(self.engine) as session:
            store_restoration(session, payload)

        return incident_id, scope, payload

    def legacy_plan(self, incident_id):
        with transaction(self.engine) as session:
            plan = RecoveryPlan(
                incident_id=incident_id,
                category="phishing",
                answers={"fixture": "yes"},
            )

            plan.tasks.append(RecoveryTask(
                task_id="fixture-task",
                title="Synthetic recovery action",
                description="Synthetic fixture",
                priority="high",
                reason="Synthetic test",
                task_order=0,
                completed=True,
            ))

            session.add(plan)

    def test_empty_response(self):
        result = self.summary()
        self.assertFalse(result["response"]["available"])

    def test_empty_evidence(self):
        self.assertEqual(self.summary()["evidence"], [])

    def test_empty_backup(self):
        self.assertEqual(
            self.summary()["backup_verifications"], []
        )

    def test_empty_restorations(self):
        self.assertEqual(self.summary()["restorations"], [])

    def test_missing_incident(self):
        with self.assertRaises(RepositoryError):
            self.summary(99999)

    def test_wrong_scope(self):
        with self.assertRaises(RepositoryError):
            self.summary(scope=SIMULATED)

    def test_unauthorized_read(self):
        with self.assertRaisesRegex(RepositoryError, "forbidden"):
            self.service.get_summary(
                self.incident_id,
                ACTUAL,
                authorize=lambda: False,
            )

    def test_unauthorized_sync(self):
        with self.assertRaisesRegex(RepositoryError, "forbidden"):
            self.service.sync_timeline(
                self.incident_id,
                ACTUAL,
                authorize=lambda: False,
            )

    def test_response_plan_available(self):
        self.response.generate(
            self.incident_id, ACTUAL, authorize=allow
        )

        self.assertTrue(self.summary()["response"]["available"])

    def test_response_progress_synchronization(self):
        plan = self.response.generate(
            self.incident_id, ACTUAL, authorize=allow
        )

        self.response.update_task(
            self.incident_id,
            plan["tasks"][0]["task_id"],
            {**ACTUAL, "completed": True},
            authorize=allow,
        )

        result = self.summary()["response"]["progress"]

        self.assertEqual(result["completed"], 1)
        self.assertEqual(result["remaining"], result["total"] - 1)

    def test_reopened_response_progress(self):
        plan = self.response.generate(
            self.incident_id, ACTUAL, authorize=allow
        )

        for completed in (True, False):
            self.response.update_task(
                self.incident_id,
                plan["tasks"][0]["task_id"],
                {**ACTUAL, "completed": completed},
                authorize=allow,
            )

        self.assertEqual(
            self.summary()["response"]["progress"]["completed"], 0
        )

    def test_reviewed_evidence_available(self):
        payload = self.link_finding()
        evidence = self.summary()["evidence"]

        self.assertTrue(evidence)
        self.assertTrue(all(
            item["result_id"] == payload["result_id"]
            for item in evidence
        ))

    def test_evidence_not_claimed_live_verified(self):
        self.link_finding()

        result = self.summary()

        self.assertEqual(
            result["counts"]["live_evidence_verifications"], 0
        )

        self.assertTrue(all(
            not item["file_content_verified"]
            for item in result["evidence"]
        ))

    def test_evidence_hash_status(self):
        self.link_finding()

        for item in self.summary()["evidence"]:
            expected = (
                "hash_recorded_not_verified"
                if item["sha256"] else "hash_unavailable"
            )

            self.assertEqual(item["integrity_status"], expected)

    def test_other_incident_evidence_excluded(self):
        self.link_finding()
        other = self.create_incident(ACTUAL)

        self.assertEqual(self.summary(other)["evidence"], [])

    def test_unlinked_evidence_excluded(self):
        payload = deepcopy(EXAMPLES["url_phishing"])
        payload["incident_id"] = None

        self.intelligence.ingest(payload, authorize=allow)

        self.assertEqual(self.summary()["evidence"], [])

    def test_restoration_visible(self):
        incident_id, scope, payload = self.restoration()
        result = self.summary(incident_id, scope)

        self.assertEqual(
            result["restorations"][0]["restoration_id"],
            payload["restoration_id"],
        )

    def test_backup_verification_visible(self):
        incident_id, scope, payload = self.restoration()
        result = self.summary(incident_id, scope)

        self.assertEqual(
            result["backup_verifications"][0]["verification_id"],
            payload["verification"]["verification_id"],
        )

    def test_recorded_hashes_match(self):
        incident_id, scope, _ = self.restoration()

        self.assertTrue(
            self.summary(incident_id, scope)
            ["restorations"][0]["recorded_hashes_match"]
        )

    def test_restoration_not_live_verified(self):
        incident_id, scope, _ = self.restoration()

        self.assertFalse(
            self.summary(incident_id, scope)
            ["restorations"][0]["live_file_verified"]
        )

    def test_restoration_scope_isolation(self):
        self.restoration()

        self.assertEqual(self.summary()["restorations"], [])

    def test_unassociated_backup_excluded(self):
        payload = deepcopy(EXAMPLES["backup_restoration"])

        with transaction(self.engine) as session:
            store_backup_verification(
                session,
                payload["verification"],
                mode="actual",
                simulation_id=None,
            )

        self.assertEqual(
            self.summary()["backup_verifications"], []
        )

    def test_empty_timeline_sync(self):
        result = self.service.sync_timeline(
            self.incident_id,
            ACTUAL,
            authorize=allow,
        )

        self.assertEqual(result["created"], 0)

    def test_restoration_timeline_sync(self):
        incident_id, scope, _ = self.restoration()

        self.service.sync_timeline(
            incident_id, scope, authorize=allow
        )

        timeline = IncidentTimelineService(self.engine).get_timeline(
            incident_id,
            mode=scope["mode"],
            simulation_id=scope["simulation_id"],
            authorize=allow,
        )

        self.assertIn(
            "RESTORATION_COMPLETED",
            {event["code"] for event in timeline["events"]},
        )

    def test_timeline_sync_idempotent(self):
        incident_id, scope, _ = self.restoration()

        first = self.service.sync_timeline(
            incident_id, scope, authorize=allow
        )

        second = self.service.sync_timeline(
            incident_id, scope, authorize=allow
        )

        self.assertGreater(first["created"], 0)
        self.assertEqual(second["created"], 0)
        self.assertEqual(
            second["duplicates"], first["created"]
        )

    def test_legacy_recovery_progress(self):
        self.legacy_plan(self.incident_id)

        result = self.summary()["legacy_recovery"]

        self.assertTrue(result["available"])
        self.assertEqual(result["progress"]["percentage"], 100)

    def test_legacy_recovery_excluded_from_simulation(self):
        incident_id = self.create_incident(SIMULATED)

        self.legacy_plan(incident_id)

        result = self.summary(
            incident_id, SIMULATED
        )["legacy_recovery"]

        self.assertFalse(result["available"])

    def test_separate_workflow_progress(self):
        self.legacy_plan(self.incident_id)

        self.response.generate(
            self.incident_id, ACTUAL, authorize=allow
        )

        result = self.summary()

        self.assertEqual(
            result["legacy_recovery"]["progress"]["percentage"], 100
        )

        self.assertEqual(
            result["response"]["progress"]["percentage"], 0
        )

    def test_legacy_recovery_timeline(self):
        self.legacy_plan(self.incident_id)

        self.service.sync_timeline(
            self.incident_id, ACTUAL, authorize=allow
        )

        timeline = IncidentTimelineService(self.engine).get_timeline(
            self.incident_id,
            mode="actual",
            authorize=allow,
        )

        self.assertIn(
            "RECOVERY_STARTED",
            {event["code"] for event in timeline["events"]},
        )

    def test_simulation_response_progress(self):
        incident_id = self.create_incident(SIMULATED)

        self.response.generate(
            incident_id, SIMULATED, authorize=allow
        )

        result = self.summary(incident_id, SIMULATED)

        self.assertTrue(result["response"]["available"])
        self.assertEqual(result["mode"], "simulated")


if __name__ == "__main__":
    unittest.main()