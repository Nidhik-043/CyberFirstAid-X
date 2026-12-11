"""Incident management tests using disposable SQLite databases."""

import unittest

from copy import deepcopy

from backend.database import transaction
from backend.platform_repository import (
    RepositoryError,
    create_detection,
)

from backend.incident_management_service import (
    IncidentManagementService,
)

from backend.dashboard_service import SecurityDashboardService

from ai_module.tests import test_database_platform as fixtures


def allow():
    return True


def deny():
    return False


def verified(*args):
    return True


def rejected(*args):
    return False


ACTUAL = {
    "schema_version": "1.0",
    "mode": "actual",
    "simulation_id": None,
}

SIMULATED = {
    "schema_version": "1.0",
    "mode": "simulated",
    "simulation_id": "test-scenario-01",
}


class IncidentManagementTests(unittest.TestCase):

    def setUp(self):
        fixtures.RepositoryTests.setUp(self)

        self.service = IncidentManagementService(
            self.engine
        )

    def create(self, scope=ACTUAL, **changes):
        return self.service.create(
            {
                **scope,
                "title": "Synthetic test incident",
                "category": "phishing",
                **changes,
            },
            authorize=allow,
        )

    def detail(self, incident, scope=ACTUAL):
        return self.service.detail(
            incident["id"],
            scope,
            authorize=allow,
        )

    def ingest(self, **changes):
        payload = deepcopy(
            fixtures.EXAMPLES["url_phishing"]
        )

        payload.update({
            "incident_id": None,
            "verdict": "suspicious",
        })

        payload.update(changes)

        with transaction(self.engine) as session:
            create_detection(session, payload)

        return payload

    def assign(self, incident, finding, **changes):
        return self.service.assign(
            incident["id"],
            {
                **ACTUAL,
                "result_id": finding["result_id"],
                "review_reference": "review-test-01",
                "confirmed": True,
                **changes,
            },
            authorize=allow,
            verify_review=verified,
        )

    def test_create_persistent_incident(self):
        incident = self.create()
        result = self.detail(incident)

        self.assertEqual(result["id"], incident["id"])
        self.assertEqual(result["status"], "active")

    def test_unique_public_ids(self):
        first = self.create()
        second = self.create()

        self.assertNotEqual(
            first["public_id"], second["public_id"]
        )

    def test_initial_risk_unassessed(self):
        incident = self.create()

        self.assertIsNone(incident["risk"]["score"])
        self.assertEqual(
            incident["risk"]["severity"], "unassessed"
        )

    def test_creation_timeline(self):
        result = self.detail(self.create())

        self.assertEqual(
            result["timeline"][0]["code"],
            "INCIDENT_CREATED",
        )

    def test_list_excludes_unmapped_legacy_incidents(self):
        self.create()

        result = self.service.list_incidents(
            ACTUAL, authorize=allow
        )

        self.assertEqual(result["total"], 1)

    def test_actual_simulated_isolation(self):
        self.create()
        self.create(SIMULATED)

        actual = self.service.list_incidents(
            ACTUAL, authorize=allow
        )

        simulated = self.service.list_incidents(
            SIMULATED, authorize=allow
        )

        self.assertEqual(actual["total"], 1)
        self.assertEqual(simulated["total"], 1)

    def test_wrong_scope_rejected(self):
        incident = self.create(SIMULATED)

        with self.assertRaisesRegex(
            RepositoryError,
            "managed_incident_not_found",
        ):
            self.detail(incident)

    def test_authorization_required(self):
        with self.assertRaisesRegex(
            RepositoryError, "forbidden"
        ):
            self.service.list_incidents(
                ACTUAL, authorize=deny
            )

    def test_invalid_title(self):
        with self.assertRaises(RepositoryError):
            self.create(title=" ")

    def test_resolve_incident(self):
        incident = self.create()

        result = self.service.change_status(
            incident["id"],
            {**ACTUAL, "action": "resolve"},
            authorize=allow,
        )

        self.assertEqual(
            result["incident"]["status"], "resolved"
        )

    def test_reopen_incident(self):
        incident = self.create()

        for action in ("resolve", "reopen"):
            self.service.change_status(
                incident["id"],
                {**ACTUAL, "action": action},
                authorize=allow,
            )

        self.assertEqual(
            self.detail(incident)["status"], "active"
        )

    def test_status_retry_no_duplicate_event(self):
        incident = self.create()

        for _ in range(2):
            self.service.change_status(
                incident["id"],
                {**ACTUAL, "action": "resolve"},
                authorize=allow,
            )

        events = self.detail(incident)["timeline"]

        self.assertEqual(
            sum(
                event["code"] == "INCIDENT_RESOLVED"
                for event in events
            ),
            1,
        )

    def test_status_filter(self):
        first = self.create()
        self.create()

        self.service.change_status(
            first["id"],
            {**ACTUAL, "action": "resolve"},
            authorize=allow,
        )

        result = self.service.list_incidents(
            ACTUAL,
            authorize=allow,
            status="resolved",
        )

        self.assertEqual(result["total"], 1)

    def test_reviewed_assignment(self):
        incident = self.create()
        finding = self.ingest()

        result = self.assign(incident, finding)

        self.assertTrue(result["created"])

        detail = self.detail(incident)

        self.assertEqual(len(detail["findings"]), 1)
        self.assertIsNotNone(detail["risk"]["score"])

    def test_assignment_retry(self):
        incident = self.create()
        finding = self.ingest()

        self.assign(incident, finding)
        result = self.assign(incident, finding)

        self.assertFalse(result["created"])

    def test_assignment_conflict(self):
        first = self.create()
        second = self.create()
        finding = self.ingest()

        self.assign(first, finding)

        with self.assertRaisesRegex(
            RepositoryError, "assignment_conflict"
        ):
            self.assign(second, finding)

    def test_unverified_review_rejected(self):
        incident = self.create()
        finding = self.ingest()

        with self.assertRaisesRegex(
            RepositoryError, "review_not_verified"
        ):
            self.service.assign(
                incident["id"],
                {
                    **ACTUAL,
                    "result_id": finding["result_id"],
                    "review_reference": "review-test",
                    "confirmed": True,
                },
                authorize=allow,
                verify_review=rejected,
            )

        self.assertEqual(
            self.detail(incident)["findings"], []
        )

    def test_resolved_incident_rejects_assignment(self):
        incident = self.create()
        finding = self.ingest()

        self.service.change_status(
            incident["id"],
            {**ACTUAL, "action": "resolve"},
            authorize=allow,
        )

        with self.assertRaisesRegex(
            RepositoryError, "incident_not_active"
        ):
            self.assign(incident, finding)

    def test_direct_producer_link_rejected(self):
        incident = self.create()

        with self.assertRaisesRegex(
            RepositoryError,
            "managed_incident_requires_review",
        ):
            self.ingest(incident_id=incident["id"])

    def test_original_producer_retry_preserved(self):
        incident = self.create()
        finding = self.ingest()

        self.assign(incident, finding)

        with transaction(self.engine) as session:
            row, created = create_detection(
                session, finding
            )

            self.assertFalse(created)
            self.assertEqual(
                row.incident_id, incident["id"]
            )

    def test_available_findings_removed_after_assignment(self):
        incident = self.create()
        finding = self.ingest()

        before = self.service.available_findings(
            ACTUAL, authorize=allow
        )

        self.assertEqual(len(before["items"]), 1)

        self.assign(incident, finding)

        after = self.service.available_findings(
            ACTUAL, authorize=allow
        )

        self.assertEqual(after["items"], [])

    def test_assignment_timeline(self):
        incident = self.create()
        finding = self.ingest()

        self.assign(incident, finding)

        codes = {
            event["code"]
            for event in self.detail(incident)["timeline"]
        }

        self.assertIn("FINDING_LINKED", codes)
        self.assertIn("FINDING_RECORDED", codes)
        self.assertIn("RISK_ASSESSED", codes)

    def test_cross_scope_assignment_rejected(self):
        incident = self.create(SIMULATED)
        finding = self.ingest()

        with self.assertRaisesRegex(
            RepositoryError, "detection_not_found"
        ):
            self.service.assign(
                incident["id"],
                {
                    **SIMULATED,
                    "result_id": finding["result_id"],
                    "review_reference": "review-cross-scope",
                    "confirmed": True,
                },
                authorize=allow,
                verify_review=verified,
            )

    def test_simulation_recovery_not_inferred(self):
        incident = self.create(SIMULATED)

        result = self.detail(incident, SIMULATED)

        self.assertIsNone(result["recovery"])

    def test_dashboard_counts_managed_incidents(self):
        self.create()

        result = SecurityDashboardService(
            self.engine
        ).get_summary(
            authorize=allow,
            mode="actual",
        )

        self.assertEqual(result["incidents"]["active"], 1)
        self.assertEqual(result["total_findings"], 0)


if __name__ == "__main__":
    unittest.main()