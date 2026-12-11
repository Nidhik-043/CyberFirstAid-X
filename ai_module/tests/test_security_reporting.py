import json
import unittest

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from pydantic import ValidationError

from backend.database import build_engine, transaction
from backend.migrations import migrate
from backend.incident_management_service import IncidentManagementService
from backend.advanced_response_service import AdvancedResponseService
from backend.threat_intelligence import UnifiedThreatIntelligence
from backend.reporting_service import SecurityReportingService
from backend.reporting_export import export_json, export_pdf
from backend.reporting_contracts import HistoryQuery
from backend.platform_repository import RepositoryError, store_restoration
from backend.risk_engine import assess_platform_risk

from ai_module.tests.test_database_platform import EXAMPLES


ACTUAL = {
    "schema_version": "1.0",
    "mode": "actual",
    "simulation_id": None,
}

SIMULATED = {
    "schema_version": "1.0",
    "mode": "simulated",
    "simulation_id": "report-training",
}


def allow():
    return True


class SecurityReportingTests(unittest.TestCase):

    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        path = Path(self.temp.name) / "reports.db"

        self.engine = build_engine(
            f"sqlite:///{path.as_posix()}"
        )

        self.addCleanup(self.engine.dispose)

        migrate(self.engine)

        self.incidents = IncidentManagementService(self.engine)
        self.response = AdvancedResponseService(self.engine)
        self.intelligence = UnifiedThreatIntelligence(self.engine)
        self.service = SecurityReportingService(self.engine)

        self.incident_id = self.create_incident(
            ACTUAL,
            "Synthetic phishing investigation",
        )

    def create_incident(
        self,
        scope,
        title,
        category="phishing",
    ):
        return self.incidents.create({
            **scope,
            "category": category,
            "title": title,
        }, authorize=allow)["id"]

    def report(self, incident_id=None, scope=ACTUAL):
        return self.service.generate_report(
            incident_id or self.incident_id,
            scope,
            authorize=allow,
        )

    def history(self, **filters):
        return self.service.history(
            {**ACTUAL, **filters},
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
                "review_reference": "report-test-review",
                "confirmed": True,
            },
            authorize=allow,
            verify_review=lambda *args: True,
        )

        return payload

    def test_report_schema(self):
        self.assertEqual(
            self.report()["schema_version"], "1.0"
        )

    def test_incident_metadata(self):
        self.assertEqual(
            self.report()["incident"]["id"],
            self.incident_id,
        )

    def test_empty_findings(self):
        self.assertEqual(self.report()["findings"], [])

    def test_unassessed_without_findings(self):
        self.assertIsNone(self.report()["risk"]["score"])
        self.assertEqual(
            self.report()["risk"]["severity"],
            "unassessed",
        )

    def test_empty_evidence(self):
        self.assertEqual(self.report()["evidence"], [])

    def test_empty_response(self):
        self.assertFalse(
            self.report()["response"]["available"]
        )

    def test_missing_incident(self):
        with self.assertRaises(RepositoryError):
            self.report(999999)

    def test_unauthorized_report(self):
        with self.assertRaisesRegex(RepositoryError, "forbidden"):
            self.service.generate_report(
                self.incident_id,
                ACTUAL,
                authorize=lambda: False,
            )

    def test_unauthorized_history(self):
        with self.assertRaisesRegex(RepositoryError, "forbidden"):
            self.service.history(
                ACTUAL,
                authorize=lambda: False,
            )

    def test_wrong_scope(self):
        with self.assertRaises(RepositoryError):
            self.report(scope=SIMULATED)

    def test_simulation_report(self):
        incident_id = self.create_incident(
            SIMULATED,
            "Simulated report",
        )

        result = self.report(incident_id, SIMULATED)

        self.assertEqual(result["mode"], "simulated")
        self.assertTrue(any(
            "SIMULATION ONLY" in item
            for item in result["limitations"]
        ))

    def test_history_actual_isolation(self):
        self.create_incident(
            SIMULATED,
            "Simulated incident",
        )

        self.assertEqual(self.history()["total"], 1)

    def test_history_simulation_isolation(self):
        self.create_incident(
            SIMULATED,
            "First scenario",
        )

        self.create_incident(
            {**SIMULATED, "simulation_id": "other-scenario"},
            "Second scenario",
        )

        result = self.service.history(
            SIMULATED,
            authorize=allow,
        )

        self.assertEqual(result["total"], 1)

    def test_search_title(self):
        self.assertEqual(
            self.history(search="PHISHING")["total"], 1
        )

    def test_search_numeric_id(self):
        self.assertEqual(
            self.history(search=str(self.incident_id))["total"], 1
        )

    def test_search_no_match(self):
        self.assertEqual(
            self.history(search="nonexistent")["total"], 0
        )

    def test_category_filter(self):
        self.create_incident(
            ACTUAL,
            "Malware investigation",
            "malware",
        )

        result = self.history(category="malware")

        self.assertEqual(result["total"], 1)
        self.assertEqual(
            result["incidents"][0]["category"], "malware"
        )

    def test_status_filter(self):
        self.assertEqual(
            self.history(status="active")["total"], 1
        )

        self.assertEqual(
            self.history(status="resolved")["total"], 0
        )

    def test_severity_filter(self):
        self.assertEqual(
            self.history(severity="unassessed")["total"], 1
        )

        self.assertEqual(
            self.history(severity="critical")["total"], 0
        )

    def test_pagination(self):
        self.create_incident(ACTUAL, "Second incident")
        self.create_incident(ACTUAL, "Third incident")

        first = self.history(limit=1, offset=0)
        second = self.history(limit=1, offset=1)

        self.assertEqual(first["total"], 3)
        self.assertEqual(len(first["incidents"]), 1)

        self.assertNotEqual(
            first["incidents"][0]["id"],
            second["incidents"][0]["id"],
        )

    def test_sorting(self):
        self.create_incident(ACTUAL, "Second incident")

        newest = self.history(sort="newest")
        oldest = self.history(sort="oldest")

        self.assertEqual(
            newest["incidents"][0]["id"],
            oldest["incidents"][-1]["id"],
        )

    def test_invalid_limit(self):
        with self.assertRaises(ValidationError):
            HistoryQuery.model_validate({
                **ACTUAL,
                "limit": 101,
            })

    def test_invalid_category(self):
        with self.assertRaises(ValidationError):
            HistoryQuery.model_validate({
                **ACTUAL,
                "category": "invalid",
            })

    def test_severity_counts(self):
        self.assertEqual(
            self.history()["severity_counts"]["unassessed"],
            1,
        )

    def test_reviewed_finding_included(self):
        payload = self.link_finding()

        self.assertEqual(
            self.report()["findings"][0]["result_id"],
            payload["result_id"],
        )

    def test_unlinked_finding_excluded(self):
        payload = deepcopy(EXAMPLES["url_phishing"])
        payload["incident_id"] = None

        self.intelligence.ingest(payload, authorize=allow)

        self.assertEqual(self.report()["findings"], [])

    def test_risk_matches_platform(self):
        payload = self.link_finding()

        expected = assess_platform_risk(payload)

        self.assertEqual(
            self.report()["risk"]["score"],
            expected.score,
        )

    def test_risk_explanations_available(self):
        self.link_finding()

        finding = self.report()["findings"][0]

        self.assertIn(
            "factors", finding["platform_risk"]
        )

    def test_evidence_integrity_not_overclaimed(self):
        self.link_finding()

        for item in self.report()["evidence"]:
            self.assertFalse(item["file_content_verified"])

    def test_response_progress(self):
        plan = self.response.generate(
            self.incident_id,
            ACTUAL,
            authorize=allow,
        )

        self.response.update_task(
            self.incident_id,
            plan["tasks"][0]["task_id"],
            {**ACTUAL, "completed": True},
            authorize=allow,
        )

        self.assertEqual(
            self.report()["response"]["progress"]["completed"],
            1,
        )

    def test_timeline_available(self):
        codes = {
            event["code"]
            for event in self.report()["timeline"]
        }

        self.assertIn("INCIDENT_CREATED", codes)

    def test_timeline_chronological(self):
        self.response.generate(
            self.incident_id,
            ACTUAL,
            authorize=allow,
        )

        timestamps = [
            event["occurred_at"]
            for event in self.report()["timeline"]
        ]

        self.assertEqual(timestamps, sorted(timestamps))

    def test_restoration_records(self):
        payload = deepcopy(EXAMPLES["backup_restoration"])

        scope = {
            "schema_version": "1.0",
            "mode": payload["mode"],
            "simulation_id": payload["simulation_id"],
        }

        incident_id = self.create_incident(
            scope,
            "Synthetic restoration report",
        )

        payload["incident_id"] = incident_id

        with transaction(self.engine) as session:
            store_restoration(session, payload)

        result = self.report(incident_id, scope)

        self.assertEqual(len(result["restorations"]), 1)
        self.assertEqual(len(result["backup_verifications"]), 1)

    def test_json_export_roundtrip(self):
        report = self.report()

        self.assertEqual(
            json.loads(export_json(report)),
            report,
        )

    def test_pdf_export_signature(self):
        data = export_pdf(self.report())

        self.assertTrue(data.startswith(b"%PDF-"))
        self.assertTrue(data.rstrip().endswith(b"%%EOF"))

    def test_pdf_with_reviewed_finding(self):
        self.link_finding()

        data = export_pdf(self.report())

        self.assertTrue(data.startswith(b"%PDF-"))

    def test_pdf_with_markup_characters(self):
        incident_id = self.create_incident(
            ACTUAL,
            "Test <incident> & review",
        )

        data = export_pdf(self.report(incident_id))

        self.assertTrue(data.startswith(b"%PDF-"))

    def test_simulated_pdf_export(self):
        incident_id = self.create_incident(
            SIMULATED,
            "Simulated PDF report",
        )

        data = export_pdf(
            self.report(incident_id, SIMULATED)
        )

        self.assertTrue(data.startswith(b"%PDF-"))

    def test_report_generation_does_not_create_timeline_events(self):
        first = self.report()
        second = self.report()

        self.assertEqual(
            first["timeline"],
            second["timeline"],
        )

    def test_report_limitations(self):
        self.assertTrue(self.report()["limitations"])

        self.assertFalse(
            self.report()["risk"]["is_probability"]
        )


if __name__ == "__main__":
    unittest.main()