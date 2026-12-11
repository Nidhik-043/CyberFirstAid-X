"""Dashboard regression tests using disposable databases."""

import unittest

from copy import deepcopy
from unittest.mock import patch

from starlette.requests import Request

from backend.database import transaction

from backend.dashboard_service import SecurityDashboardService
from backend.dashboard_api import local_dashboard_allowed

from backend.platform_repository import (
    RepositoryError,
    create_detection,
)

from backend.timeline_service import IncidentTimelineService
from backend.risk_engine import assess_platform_risk

from ai_module.tests import test_database_platform as fixtures


def allow():
    return True


def deny():
    return False


class DashboardTests(unittest.TestCase):

    def setUp(self):
        fixtures.RepositoryTests.setUp(self)
        self.dashboard = SecurityDashboardService(self.engine)

    def ingest(self, name="url_phishing", **changes):
        payload = deepcopy(fixtures.EXAMPLES[name])
        payload.update(changes)

        with transaction(self.engine) as session:
            create_detection(session, payload)

        return payload

    def summary(self, **changes):
        return self.dashboard.get_summary(
            authorize=allow,
            **changes,
        )

    def test_empty_dashboard(self):
        result = self.summary()
        self.assertEqual(result["total_findings"], 0)
        self.assertEqual(result["recent_findings"], [])
        self.assertEqual(result["incidents"]["total"], 0)

    def test_single_finding(self):
        self.ingest()
        result = self.summary()
        self.assertEqual(result["total_findings"], 1)
        self.assertEqual(result["by_category"]["phishing"], 1)

    def test_category_counts(self):
        self.ingest()
        result = self.summary()
        self.assertEqual(
            sum(result["by_category"].values()),
            result["total_findings"],
        )

    def test_severity_counts(self):
        self.ingest()
        result = self.summary()
        self.assertEqual(
            sum(result["by_severity"].values()),
            result["total_findings"],
        )

    def test_risk_score_matches_engine(self):
        payload = self.ingest()

        result = self.summary()["recent_findings"][0]

        self.assertEqual(
            result["score"],
            assess_platform_risk(payload).score,
        )

    def test_actual_simulated_isolation(self):
        self.ingest()
        simulated = self.ingest("simulated_ransomware")

        actual = self.summary()

        simulation = self.summary(
            mode="simulated",
            simulation_id=simulated["simulation_id"],
        )

        self.assertEqual(actual["total_findings"], 1)
        self.assertEqual(simulation["total_findings"], 1)

        self.assertEqual(
            actual["by_category"]["ransomware"], 0
        )

        self.assertEqual(
            simulation["by_category"]["ransomware"], 1
        )

    def test_simulation_recovery_not_fabricated(self):
        simulated = self.ingest("simulated_ransomware")

        result = self.summary(
            mode="simulated",
            simulation_id=simulated["simulation_id"],
        )

        self.assertIsNone(result["recovery"])

    def test_other_simulation_empty(self):
        self.ingest("simulated_ransomware")

        result = self.summary(
            mode="simulated",
            simulation_id="unrelated-scenario",
        )

        self.assertEqual(result["total_findings"], 0)

    def test_missing_simulation_id(self):
        with self.assertRaises(RepositoryError):
            self.summary(mode="simulated")

    def test_authorization(self):
        with self.assertRaisesRegex(
            RepositoryError, "forbidden"
        ):
            self.dashboard.get_summary(
                authorize=deny
            )

    def test_confirmed_linked_incident(self):
        self.ingest(incident_id=41)

        result = self.summary()

        self.assertEqual(result["incidents"]["total"], 1)
        self.assertEqual(result["recent_incidents"][0]["id"], 41)

    def test_unlinked_findings_not_incidents(self):
        self.ingest(incident_id=None)

        result = self.summary()

        self.assertEqual(result["total_findings"], 1)
        self.assertEqual(result["incidents"]["total"], 0)

    def test_duplicate_delivery_not_inflated(self):
        payload = self.ingest()

        with transaction(self.engine) as session:
            create_detection(session, payload)

        self.assertEqual(
            self.summary()["total_findings"], 1
        )

    def test_unknown_risk_remains_unknown(self):
        self.ingest(
            "partial_detection",
            status="failed",
            incident_id=None,
        )

        result = self.summary()

        self.assertEqual(
            result["by_severity"]["unassessed"], 1
        )

        self.assertIsNone(
            result["recent_findings"][0]["score"]
        )

    def test_no_private_subject_exposed(self):
        self.ingest()

        finding = self.summary()["recent_findings"][0]

        self.assertNotIn("subject", finding)
        self.assertNotIn("description", finding)
        self.assertNotIn("idempotency_key", finding)

    def test_no_tasks_not_reported_as_complete(self):
        result = self.summary()["recovery"]

        self.assertEqual(result["total_tasks"], 0)
        self.assertIsNone(result["completion_percent"])

    def test_read_only_summary(self):
        self.ingest()

        first = self.summary()
        second = self.summary()

        first.pop("generated_at")
        second.pop("generated_at")

        self.assertEqual(first, second)

    def test_timeline_activity(self):
        payload = self.ingest(incident_id=41)

        timeline = IncidentTimelineService(self.engine)

        timeline.sync_detection(
            payload["result_id"],
            mode="actual",
            authorize=allow,
        )

        result = self.summary()

        self.assertGreaterEqual(
            len(result["recent_activity"]), 2
        )

    def test_recent_findings_limit(self):
        for number in range(12):
            self.ingest(
                result_id=f"dashboard-result-{number}",
                idempotency_key=f"dashboard-key-{number}",
                incident_id=None,
            )

        result = self.summary()

        self.assertEqual(result["total_findings"], 12)
        self.assertEqual(len(result["recent_findings"]), 10)


class DashboardAccessTests(unittest.TestCase):

    def request(self, client="127.0.0.1", headers=None):
        return Request({
            "type": "http",
            "method": "GET",
            "scheme": "http",
            "path": "/api/platform/dashboard/summary",
            "root_path": "",
            "query_string": b"",
            "server": ("127.0.0.1", 8000),
            "client": (client, 50000),
            "headers": headers or [],
        })

    def test_disabled_by_default(self):
        with patch.dict("os.environ", {"CFA_LOCAL_DASHBOARD": "0"}):
            self.assertFalse(
                local_dashboard_allowed(self.request())
            )

    def test_enabled_local_request(self):
        with patch.dict("os.environ", {"CFA_LOCAL_DASHBOARD": "1"}):
            self.assertTrue(
                local_dashboard_allowed(self.request())
            )

    def test_remote_request_rejected(self):
        with patch.dict("os.environ", {"CFA_LOCAL_DASHBOARD": "1"}):
            self.assertFalse(
                local_dashboard_allowed(
                    self.request(client="192.0.2.10")
                )
            )

    def test_forwarded_request_rejected(self):
        with patch.dict("os.environ", {"CFA_LOCAL_DASHBOARD": "1"}):
            self.assertFalse(
                local_dashboard_allowed(
                    self.request(headers=[
                        (b"x-forwarded-for", b"192.0.2.10")
                    ])
                )
            )

    def test_untrusted_origin_rejected(self):
        with patch.dict("os.environ", {"CFA_LOCAL_DASHBOARD": "1"}):
            self.assertFalse(
                local_dashboard_allowed(
                    self.request(headers=[
                        (b"origin", b"https://example.invalid")
                    ])
                )
            )


if __name__ == "__main__":
    unittest.main()