"""Incident timeline tests using disposable SQLite databases."""

import unittest

from copy import deepcopy
from datetime import datetime, timedelta, timezone

from backend.database import transaction

from backend.platform_repository import (
    RepositoryError,
    create_detection,
)

from backend.timeline_engine import (
    detection_events,
    event_identity,
)

from backend.timeline_service import IncidentTimelineService

from ai_module.tests import test_database_platform as fixtures


EXAMPLES = fixtures.EXAMPLES


def allow():
    return True


def deny():
    return False


class TimelineEngineTests(unittest.TestCase):

    def test_deterministic_event_identity(self):
        arguments = {
            "incident_id": 41,
            "mode": "actual",
            "simulation_id": None,
            "code": "FINDING_RECORDED",
            "source_id": "finding-1",
        }

        self.assertEqual(
            event_identity(**arguments),
            event_identity(**arguments),
        )

    def test_distinct_source_identity(self):
        arguments = {
            "incident_id": 41,
            "mode": "actual",
            "simulation_id": None,
            "code": "FINDING_RECORDED",
            "source_id": "finding-1",
        }

        self.assertNotEqual(
            event_identity(**arguments),
            event_identity(**(
                arguments | {"source_id": "finding-2"}
            )),
        )

    def test_detection_event_generation(self):
        payload = deepcopy(EXAMPLES["url_phishing"])
        payload["incident_id"] = 41

        events = detection_events(payload)

        codes = {event.code for event in events}

        self.assertIn("FINDING_RECORDED", codes)
        self.assertIn("ANALYSIS_COMPLETED", codes)

    def test_unlinked_detection_rejected(self):
        payload = deepcopy(EXAMPLES["url_phishing"])
        payload["incident_id"] = None

        with self.assertRaisesRegex(
            ValueError, "unconfirmed_incident_membership"
        ):
            detection_events(payload)

    def test_failed_analysis_not_reported_as_completed(self):
        payload = deepcopy(EXAMPLES["partial_detection"])
        payload["incident_id"] = 41
        payload["status"] = "failed"

        codes = {
            event.code
            for event in detection_events(payload)
        }

        self.assertIn("ANALYSIS_FAILED", codes)
        self.assertNotIn("ANALYSIS_COMPLETED", codes)

    def test_evidence_reference_not_verification(self):
        payload = deepcopy(EXAMPLES["url_phishing"])
        payload["incident_id"] = 41

        codes = {
            event.code
            for event in detection_events(payload)
        }

        self.assertIn("EVIDENCE_REFERENCED", codes)
        self.assertNotIn("EVIDENCE_VERIFIED", codes)

    def test_simulation_preserved(self):
        payload = deepcopy(
            EXAMPLES["simulated_ransomware"]
        )

        payload["incident_id"] = 41

        for event in detection_events(payload):
            self.assertEqual(event.mode, "simulated")
            self.assertEqual(
                event.simulation_id,
                payload["simulation_id"],
            )

    def test_input_unchanged(self):
        payload = deepcopy(EXAMPLES["url_phishing"])
        payload["incident_id"] = 41

        original = deepcopy(payload)

        detection_events(payload)

        self.assertEqual(original, payload)


class TimelineServiceTests(unittest.TestCase):

    def setUp(self):
        # Reuse the existing tested disposable database fixture.
        fixtures.RepositoryTests.setUp(self)

        self.timeline = IncidentTimelineService(
            self.engine
        )

        self.timestamp = datetime(
            2026, 12, 11, 10, 0,
            tzinfo=timezone.utc,
        )

    def event(self, **changes):
        return {
            "schema_version": "1.0",
            "event_id": "timeline-test-event",
            "incident_id": 41,
            "code": "INCIDENT_CREATED",
            "occurred_at": self.timestamp,
            "mode": "actual",
            "simulation_id": None,
            "detection_id": None,
            **changes,
        }

    def read(self, **changes):
        return self.timeline.get_timeline(
            41,
            authorize=allow,
            **({"mode": "actual"} | changes),
        )

    def test_record_and_read(self):
        result = self.timeline.record_event(
            self.event(), authorize=allow
        )

        self.assertTrue(result["created"])
        self.assertEqual(self.read()["total"], 1)

    def test_exact_retry_is_idempotent(self):
        first = self.timeline.record_event(
            self.event(), authorize=allow
        )

        second = self.timeline.record_event(
            self.event(), authorize=allow
        )

        self.assertTrue(first["created"])
        self.assertFalse(second["created"])
        self.assertEqual(self.read()["total"], 1)

    def test_conflicting_retry_rejected(self):
        self.timeline.record_event(
            self.event(), authorize=allow
        )

        with self.assertRaisesRegex(
            RepositoryError, "timeline_event_conflict"
        ):
            self.timeline.record_event(
                self.event(code="INCIDENT_RESOLVED"),
                authorize=allow,
            )

    def test_chronological_order(self):
        later = self.event(
            event_id="event-later",
            occurred_at=self.timestamp + timedelta(hours=1),
        )

        earlier = self.event(
            event_id="event-earlier",
        )

        self.timeline.record_batch(
            [later, earlier], authorize=allow
        )

        ids = [
            event["event_id"]
            for event in self.read()["events"]
        ]

        self.assertEqual(
            ids, ["event-earlier", "event-later"]
        )

    def test_equal_timestamp_order(self):
        self.timeline.record_batch([
            self.event(event_id="event-b"),
            self.event(event_id="event-a"),
        ], authorize=allow)

        ids = [
            event["event_id"]
            for event in self.read()["events"]
        ]

        self.assertEqual(ids, ["event-a", "event-b"])

    def test_authorization_required(self):
        with self.assertRaisesRegex(
            RepositoryError, "forbidden"
        ):
            self.timeline.record_event(
                self.event(), authorize=deny
            )

        with self.assertRaisesRegex(
            RepositoryError, "forbidden"
        ):
            self.timeline.get_timeline(
                41, mode="actual", authorize=deny
            )

        self.assertEqual(self.read()["total"], 0)

    def test_missing_incident_rejected(self):
        with self.assertRaisesRegex(
            RepositoryError, "incident_not_found"
        ):
            self.timeline.record_event(
                self.event(incident_id=999999),
                authorize=allow,
            )

    def test_unknown_event_rejected(self):
        with self.assertRaisesRegex(
            RepositoryError, "invalid_timeline_event"
        ):
            self.timeline.record_event(
                self.event(code="UNKNOWN_EVENT"),
                authorize=allow,
            )

    def test_actual_simulated_isolation(self):
        self.timeline.record_event(
            self.event(), authorize=allow
        )

        self.timeline.record_event(
            self.event(
                event_id="simulated-event",
                mode="simulated",
                simulation_id="scenario-1",
            ),
            authorize=allow,
        )

        self.assertEqual(self.read()["total"], 1)

        simulated = self.read(
            mode="simulated",
            simulation_id="scenario-1",
        )

        self.assertEqual(simulated["total"], 1)

        self.assertEqual(
            simulated["events"][0]["event_id"],
            "simulated-event",
        )

    def test_different_simulations_isolated(self):
        self.timeline.record_event(
            self.event(
                mode="simulated",
                simulation_id="scenario-1",
            ),
            authorize=allow,
        )

        self.assertEqual(
            self.read(
                mode="simulated",
                simulation_id="scenario-2",
            )["total"],
            0,
        )

    def test_missing_simulation_id_rejected(self):
        with self.assertRaisesRegex(
            RepositoryError, "invalid_payload"
        ):
            self.read(mode="simulated")

    def test_incident_isolation(self):
        self.timeline.record_event(
            self.event(incident_id=42),
            authorize=allow,
        )

        self.assertEqual(self.read()["total"], 0)

    def test_group_filter(self):
        self.timeline.record_batch([
            self.event(),
            self.event(
                event_id="response-event",
                code="RESPONSE_PLAN_CREATED",
            ),
        ], authorize=allow)

        response = self.read(group="response")

        self.assertEqual(response["total"], 1)

        self.assertEqual(
            response["events"][0]["code"],
            "RESPONSE_PLAN_CREATED",
        )

    def test_pagination(self):
        self.timeline.record_batch([
            self.event(event_id="event-1"),
            self.event(event_id="event-2"),
        ], authorize=allow)

        first = self.read(limit=1)
        second = self.read(limit=1, offset=1)

        self.assertEqual(first["total"], 2)

        self.assertNotEqual(
            first["events"][0]["event_id"],
            second["events"][0]["event_id"],
        )

    def test_invalid_pagination(self):
        with self.assertRaisesRegex(
            RepositoryError, "invalid_pagination"
        ):
            self.read(limit=0)

    def test_empty_timeline(self):
        result = self.read()

        self.assertEqual(result["total"], 0)
        self.assertEqual(result["events"], [])
        self.assertIsNone(result["first_event_at"])
        self.assertIsNone(result["last_event_at"])

    def test_batch_rollback(self):
        with self.assertRaisesRegex(
            RepositoryError, "invalid_timeline_event"
        ):
            self.timeline.record_batch([
                self.event(),
                self.event(
                    event_id="invalid-event",
                    code="UNKNOWN_EVENT",
                ),
            ], authorize=allow)

        self.assertEqual(self.read()["total"], 0)

    def test_mixed_scope_batch_rejected(self):
        with self.assertRaisesRegex(
            RepositoryError, "mixed_timeline_scope"
        ):
            self.timeline.record_batch([
                self.event(),
                self.event(
                    event_id="other-event",
                    incident_id=42,
                ),
            ], authorize=allow)

        self.assertEqual(self.read()["total"], 0)

    def test_sync_stored_detection(self):
        payload = deepcopy(EXAMPLES["url_phishing"])
        payload["incident_id"] = 41

        with transaction(self.engine) as session:
            create_detection(session, payload)

        result = self.timeline.sync_detection(
            payload["result_id"],
            mode="actual",
            authorize=allow,
        )

        self.assertGreaterEqual(result["created"], 2)

        self.assertEqual(
            self.read()["total"],
            result["created"],
        )

    def test_sync_detection_retry(self):
        payload = deepcopy(EXAMPLES["url_phishing"])
        payload["incident_id"] = 41

        with transaction(self.engine) as session:
            create_detection(session, payload)

        first = self.timeline.sync_detection(
            payload["result_id"],
            mode="actual",
            authorize=allow,
        )

        second = self.timeline.sync_detection(
            payload["result_id"],
            mode="actual",
            authorize=allow,
        )

        self.assertEqual(second["created"], 0)

        self.assertEqual(
            second["duplicates"],
            first["created"],
        )

    def test_wrong_incident_detection_rejected(self):
        payload = deepcopy(EXAMPLES["url_phishing"])
        payload["incident_id"] = 42

        with transaction(self.engine) as session:
            create_detection(session, payload)

        with self.assertRaisesRegex(
            RepositoryError, "timeline_detection_mismatch"
        ):
            self.timeline.record_event(
                self.event(
                    code="FINDING_RECORDED",
                    detection_id=payload["result_id"],
                ),
                authorize=allow,
            )

    def test_unlinked_detection_sync_rejected(self):
        payload = deepcopy(EXAMPLES["url_phishing"])
        payload["incident_id"] = None

        with transaction(self.engine) as session:
            create_detection(session, payload)

        with self.assertRaisesRegex(
            RepositoryError,
            "unconfirmed_incident_membership",
        ):
            self.timeline.sync_detection(
                payload["result_id"],
                mode="actual",
                authorize=allow,
            )

    def test_timestamp_timezone_preserved(self):
        self.timeline.record_event(
            self.event(), authorize=allow
        )

        timestamp = self.read()["events"][0]["occurred_at"]

        self.assertEqual(
            datetime.fromisoformat(timestamp),
            self.timestamp,
        )

    def test_read_does_not_create_events(self):
        first = self.read()
        second = self.read()

        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()