import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from sqlalchemy import inspect

from backend.database import build_engine
from backend.migrations import migrate
from backend.platform_repository import RepositoryError
from backend.incident_management_service import IncidentManagementService
from backend.advanced_response_engine import build_response
from backend.advanced_response_service import AdvancedResponseService
from backend.timeline_service import IncidentTimelineService


ACTUAL = {
    "schema_version": "1.0",
    "mode": "actual",
    "simulation_id": None,
}

SIMULATED = {
    "schema_version": "1.0",
    "mode": "simulated",
    "simulation_id": "response-training",
}


def allow():
    return True


def deny():
    return False


def codes(result):
    return {task["task_id"] for task in result["tasks"]}


class ResponseEngineTests(unittest.TestCase):

    def test_phishing(self):
        result = build_response("phishing", [], ACTUAL)
        self.assertIn("stop-interaction", codes(result))

    def test_email(self):
        result = build_response("email", [], ACTUAL)
        self.assertIn("report-message", codes(result))

    def test_malware(self):
        result = build_response("malware", [], ACTUAL)
        self.assertIn("isolate-device", codes(result))

    def test_ransomware(self):
        result = build_response("ransomware", [], ACTUAL)
        self.assertIn("protect-backups", codes(result))

    def test_credential_exposure(self):
        result = build_response(
            "phishing", [],
            {**ACTUAL, "credentials_entered": "yes"},
        )
        self.assertIn("secure-account", codes(result))

    def test_clicked_link(self):
        result = build_response(
            "phishing", [],
            {**ACTUAL, "clicked_link": "yes"},
        )
        self.assertIn("review-link-exposure", codes(result))

    def test_attachment_exposure(self):
        result = build_response(
            "email", [],
            {**ACTUAL, "attachment_opened": "yes"},
        )
        self.assertIn("endpoint-investigation", codes(result))

    def test_financial_loss(self):
        result = build_response(
            "other", [],
            {**ACTUAL, "money_lost": "yes"},
        )
        self.assertIn("financial-response", codes(result))

    def test_backup_available(self):
        result = build_response(
            "ransomware", [],
            {**ACTUAL, "backup_available": "yes"},
        )
        self.assertIn("verify-backup", codes(result))

    def test_backup_unknown(self):
        result = build_response("ransomware", [], ACTUAL)
        self.assertIn("locate-backup", codes(result))

    def test_device_already_isolated(self):
        result = build_response(
            "malware", [],
            {**ACTUAL, "device_isolated": "yes"},
        )
        self.assertIn("maintain-isolation", codes(result))
        self.assertNotIn("isolate-device", codes(result))

    def test_organization_device(self):
        result = build_response(
            "other", [],
            {**ACTUAL, "organization_device": "yes"},
        )
        self.assertIn("notify-organization", codes(result))

    def test_simulation_warning(self):
        result = build_response("ransomware", [], SIMULATED)
        self.assertTrue(all(
            task["instructions"].startswith("SIMULATION ONLY:")
            for task in result["tasks"]
        ))

    def test_unassessed_without_findings(self):
        result = build_response("other", [], ACTUAL)
        self.assertEqual(result["severity"], "unassessed")

    def test_no_duplicate_actions(self):
        result = build_response(
            "ransomware", [],
            {
                **ACTUAL,
                "files_encrypted": "yes",
                "attachment_opened": "yes",
            },
        )
        self.assertEqual(len(codes(result)), len(result["tasks"]))

    def test_input_preserved(self):
        payload = deepcopy(ACTUAL)
        build_response("phishing", [], payload)
        self.assertEqual(payload, ACTUAL)

    def test_priority_order(self):
        result = build_response("ransomware", [], ACTUAL)
        order = {"immediate": 0, "high": 1, "follow_up": 2}
        values = [order[task["priority"]] for task in result["tasks"]]
        self.assertEqual(values, sorted(values))


class ResponseServiceTests(unittest.TestCase):

    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        path = Path(self.temp.name) / "response.db"

        self.engine = build_engine(f"sqlite:///{path.as_posix()}")
        self.addCleanup(self.engine.dispose)

        migrate(self.engine)

        self.incidents = IncidentManagementService(self.engine)
        self.service = AdvancedResponseService(self.engine)

        result = self.incidents.create(
            {
                **ACTUAL,
                "category": "phishing",
                "title": "Synthetic response test incident",
            },
            authorize=allow,
        )

        self.incident_id = result["id"]

    def generate(self, **answers):
        return self.service.generate(
            self.incident_id,
            {**ACTUAL, **answers},
            authorize=allow,
        )

    def test_migration_tables(self):
        tables = inspect(self.engine).get_table_names()
        self.assertIn("advanced_response_plans", tables)
        self.assertIn("advanced_response_tasks", tables)

    def test_empty_plan(self):
        result = self.service.get_plan(
            self.incident_id, ACTUAL, authorize=allow
        )
        self.assertFalse(result["plan_exists"])
        self.assertIsNone(result["progress"]["percentage"])

    def test_generate_and_persist(self):
        result = self.generate(credentials_entered="yes")

        self.assertTrue(result["plan_exists"])

        saved = self.service.get_plan(
            self.incident_id, ACTUAL, authorize=allow
        )

        self.assertEqual(result, saved)

    def test_task_completion(self):
        result = self.generate()
        task = result["tasks"][0]["task_id"]

        updated = self.service.update_task(
            self.incident_id,
            task,
            {**ACTUAL, "completed": True},
            authorize=allow,
        )

        self.assertEqual(updated["progress"]["completed"], 1)

    def test_task_reopen(self):
        result = self.generate()
        task = result["tasks"][0]["task_id"]

        for completed in (True, False):
            updated = self.service.update_task(
                self.incident_id,
                task,
                {**ACTUAL, "completed": completed},
                authorize=allow,
            )

        self.assertEqual(updated["progress"]["completed"], 0)

    def test_regeneration_preserves_unchanged_progress(self):
        result = self.generate()
        task = result["tasks"][0]["task_id"]

        self.service.update_task(
            self.incident_id,
            task,
            {**ACTUAL, "completed": True},
            authorize=allow,
        )

        updated = self.generate()
        self.assertEqual(updated["progress"]["completed"], 1)

    def test_obsolete_tasks_removed(self):
        self.generate(credentials_entered="yes")
        updated = self.generate(credentials_entered="no")
        self.assertNotIn("secure-account", codes(updated))

    def test_wrong_scope_rejected(self):
        with self.assertRaises(RepositoryError):
            self.service.get_plan(
                self.incident_id, SIMULATED, authorize=allow
            )

    def test_authorization_required(self):
        with self.assertRaises(RepositoryError):
            self.service.generate(
                self.incident_id, ACTUAL, authorize=deny
            )

    def test_unknown_task_rejected(self):
        self.generate()

        with self.assertRaises(RepositoryError):
            self.service.update_task(
                self.incident_id,
                "missing-task",
                {**ACTUAL, "completed": True},
                authorize=allow,
            )

    def test_plan_creation_timeline(self):
        self.generate()
        self.generate()

        timeline = IncidentTimelineService(self.engine).get_timeline(
            self.incident_id,
            mode="actual",
            authorize=allow,
        )

        events = [
            item for item in timeline["events"]
            if item["code"] == "RESPONSE_PLAN_CREATED"
        ]

        self.assertEqual(len(events), 1)

    def test_completion_timeline_idempotency(self):
        result = self.generate()
        task = result["tasks"][0]["task_id"]

        for _ in range(2):
            self.service.update_task(
                self.incident_id,
                task,
                {**ACTUAL, "completed": True},
                authorize=allow,
            )

        timeline = IncidentTimelineService(self.engine).get_timeline(
            self.incident_id,
            mode="actual",
            authorize=allow,
        )

        events = [
            item for item in timeline["events"]
            if item["code"] == "RESPONSE_ACTION_COMPLETED"
        ]

        self.assertEqual(len(events), 1)


if __name__ == "__main__":
    unittest.main()