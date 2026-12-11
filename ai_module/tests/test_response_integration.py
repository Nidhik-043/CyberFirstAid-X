import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.database import build_engine
from backend.migrations import migrate
from backend.threat_intelligence import UnifiedThreatIntelligence
from backend.risk_engine import assess_platform_risk
from backend.incident_management_service import IncidentManagementService
from backend.advanced_response_service import AdvancedResponseService
from backend.platform_repository import RepositoryError

from ai_module.tests.test_database_platform import EXAMPLES


ACTUAL = {
    "schema_version": "1.0",
    "mode": "actual",
    "simulation_id": None,
}


def allow():
    return True


class LinkedFindingResponseTests(unittest.TestCase):

    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        path = Path(self.temp.name) / "integration.db"

        self.engine = build_engine(f"sqlite:///{path.as_posix()}")
        self.addCleanup(self.engine.dispose)

        migrate(self.engine)

        self.intelligence = UnifiedThreatIntelligence(self.engine)
        self.incidents = IncidentManagementService(self.engine)
        self.response = AdvancedResponseService(self.engine)

        self.incident_id = self.incidents.create(
            {
                **ACTUAL,
                "category": "phishing",
                "title": "Synthetic linked finding integration",
            },
            authorize=allow,
        )["id"]

    def finding(self):
        payload = deepcopy(EXAMPLES["url_phishing"])

        payload["incident_id"] = None
        payload["verdict"] = "malicious"

        return payload

    def ingest(self):
        payload = self.finding()

        result = self.intelligence.ingest(
            payload,
            authorize=allow,
        )

        self.assertTrue(result["created"])

        return payload

    def assign(self, payload):
        result_id = payload["result_id"]
        reference = "synthetic-reviewed-link"

        result = self.incidents.assign(
            self.incident_id,
            {
                **ACTUAL,
                "result_id": result_id,
                "review_reference": reference,
                "confirmed": True,
            },
            authorize=allow,
            verify_review=lambda *args: True,
        )

        self.assertTrue(result["created"])

    def generate(self):
        return self.response.generate(
            self.incident_id,
            ACTUAL,
            authorize=allow,
        )

    def test_unlinked_finding_not_used(self):
        self.ingest()

        result = self.generate()

        self.assertEqual(result["finding_ids"], [])
        self.assertEqual(result["severity"], "unassessed")

    def test_reviewed_finding_used(self):
        payload = self.ingest()
        self.assign(payload)

        result = self.generate()

        self.assertEqual(
            result["finding_ids"],
            [payload["result_id"]],
        )

    def test_risk_matches_platform_engine(self):
        payload = self.ingest()
        self.assign(payload)

        expected = assess_platform_risk(payload)

        result = self.generate()

        self.assertEqual(result["severity"], expected.severity)

    def test_elevated_risk_generates_urgent_response(self):
        payload = self.ingest()
        self.assign(payload)

        result = self.generate()

        self.assertIn(result["severity"], {"high", "critical"})

        tasks = {
            task["task_id"]: task
            for task in result["tasks"]
        }

        self.assertIn("urgent-review", tasks)

        self.assertEqual(
            tasks["urgent-review"]["priority"],
            "immediate",
        )

    def test_simulated_scope_cannot_read_actual_plan(self):
        payload = self.ingest()
        self.assign(payload)
        self.generate()

        with self.assertRaises(RepositoryError):
            self.response.get_plan(
                self.incident_id,
                {
                    "schema_version": "1.0",
                    "mode": "simulated",
                    "simulation_id": "isolated-training",
                },
                authorize=allow,
            )


if __name__ == "__main__":
    unittest.main()