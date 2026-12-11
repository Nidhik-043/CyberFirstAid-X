import unittest
from tempfile import TemporaryDirectory
from pathlib import Path
from copy import deepcopy

from backend.database import build_engine, transaction
from backend.migrations import migrate
from backend.ownership_service import (
    SessionService,
    require_incident_owner,
    require_detection_owner,
    require_assignment_ownership,
)
from backend.incident_management_service import IncidentManagementService
from backend.platform_repository import (
    create_detection,
    RepositoryError,
)
from ai_module.tests.test_database_platform import EXAMPLES


class RecordOwnershipTests(unittest.TestCase):

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.engine = build_engine(
            "sqlite:///" +
            (Path(directory.name) / "ownership.db").as_posix()
        )

        self.addCleanup(self.engine.dispose)
        migrate(self.engine)

        sessions = SessionService(self.engine)

        self.first = sessions.resolve(
            sessions.create_guest()["access_token"]
        )

        self.second = sessions.resolve(
            sessions.create_guest()["access_token"]
        )

        self.incidents = IncidentManagementService(self.engine)

    def incident(self, principal):
        return self.incidents.create({
            "schema_version": "1.0",
            "mode": "actual",
            "simulation_id": None,
            "category": "phishing",
            "title": "Synthetic ownership test",
        }, authorize=lambda: True, principal=principal)["id"]

    def finding(self):
        payload = deepcopy(EXAMPLES["url_phishing"])
        payload["incident_id"] = None
        return payload

    def test_incident_owner_created(self):
        incident_id = self.incident(self.first)

        with transaction(self.engine, write=False) as session:
            require_incident_owner(
                session, incident_id, self.first
            )

    def test_other_guest_cannot_access_incident(self):
        incident_id = self.incident(self.first)

        with transaction(self.engine, write=False) as session:
            with self.assertRaises(RepositoryError):
                require_incident_owner(
                    session, incident_id, self.second
                )

    def test_unowned_incident_not_claimed(self):
        incident_id = self.incident(None)

        with transaction(self.engine, write=False) as session:
            with self.assertRaises(RepositoryError):
                require_incident_owner(
                    session, incident_id, self.first
                )

    def test_detection_owner_created(self):
        payload = self.finding()

        with transaction(self.engine) as session:
            row, created = create_detection(
                session, payload, principal=self.first
            )

            self.assertTrue(created)

            require_detection_owner(
                session, row.result_id, self.first
            )

    def test_detection_retry_same_owner(self):
        payload = self.finding()

        with transaction(self.engine) as session:
            create_detection(
                session, payload, principal=self.first
            )

            row, created = create_detection(
                session, payload, principal=self.first
            )

            self.assertFalse(created)

    def test_detection_retry_other_owner_denied(self):
        payload = self.finding()

        with transaction(self.engine) as session:
            create_detection(
                session, payload, principal=self.first
            )

        with transaction(self.engine) as session:
            with self.assertRaises(RepositoryError):
                create_detection(
                    session, payload, principal=self.second
                )

    def test_unowned_detection_retry_denied(self):
        payload = self.finding()

        with transaction(self.engine) as session:
            create_detection(session, payload)

        with transaction(self.engine) as session:
            with self.assertRaises(RepositoryError):
                create_detection(
                    session, payload, principal=self.first
                )

    def test_cross_owner_incident_reference_denied(self):
        incident_id = self.incident(self.first)
        payload = self.finding()
        payload["incident_id"] = incident_id

        with transaction(self.engine) as session:
            with self.assertRaises(RepositoryError):
                create_detection(
                    session, payload, principal=self.second
                )

    def test_same_owner_assignment_check(self):
        incident_id = self.incident(self.first)
        payload = self.finding()

        with transaction(self.engine) as session:
            row, _ = create_detection(
                session, payload, principal=self.first
            )

            require_assignment_ownership(
                session,
                incident_id,
                row.result_id,
                self.first,
            )

    def test_cross_owner_assignment_check(self):
        incident_id = self.incident(self.first)
        payload = self.finding()

        with transaction(self.engine) as session:
            row, _ = create_detection(
                session, payload, principal=self.second
            )

            with self.assertRaises(RepositoryError):
                require_assignment_ownership(
                    session,
                    incident_id,
                    row.result_id,
                    self.first,
                )


if __name__ == "__main__":
    unittest.main()