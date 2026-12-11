"""Member 3 integration tests using disposable SQLite files only."""

import json
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from pydantic import ValidationError
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.exc import IntegrityError

from backend import database, migrations, platform_models as models
from backend.database import build_engine, transaction
from backend.emergency.models import RecoveryPlan, RecoveryTask
from backend.models import Incident
from backend.platform_repository import (
    RepositoryError, create_detection, create_incident_mapping, detection_payload,
    get_backup_verification, get_detection, get_incident_mapping, get_restoration,
    list_detections, list_timeline, record_timeline_event, store_backup_verification,
    store_restoration,
)
from backend.platform_service import authorized_transaction, serialize_response


ROOT = Path(__file__).resolve().parents[2]
EXAMPLE_TEXT = (
    ROOT / "docs" / "member3" / "SHARED_INTEGRATION_CONTRACT.md"
).read_text(encoding="utf-8")
EXAMPLES = json.loads(EXAMPLE_TEXT.split("```json\n", 1)[1].split("\n```", 1)[0])


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory(prefix=".test-db-", dir=ROOT / "backend")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.engine = build_engine(f"sqlite:///{self.directory / 'isolated.db'}")
        self.addCleanup(self.engine.dispose)

    def test_database_configuration_and_tracked_path_guard(self):
        relative = database.database_url("sqlite:///instance/data.db")
        self.assertEqual(Path(relative.database), ROOT / "backend" / "instance" / "data.db")
        with self.assertRaisesRegex(ValueError, "working copy"):
            build_engine(f"sqlite:///{database.TRACKED_DATABASE}")
        raw = create_engine(f"sqlite:///{database.TRACKED_DATABASE}")
        try:
            with self.assertRaisesRegex(ValueError, "working copy"):
                migrations.migrate(raw)
        finally:
            raw.dispose()

    def test_seed_once_from_read_only_snapshot(self):
        seed = self.directory / "seed.db"
        working = self.directory / "runtime" / "copy.db"
        with sqlite3.connect(seed) as connection:
            connection.execute("CREATE TABLE sample (id INTEGER PRIMARY KEY)")
            connection.execute("INSERT INTO sample VALUES (7)")
        connection.close()
        original = seed.read_bytes()
        with patch.object(database, "TRACKED_DATABASE", seed), patch.object(
            database, "DEFAULT_DATABASE", working
        ):
            database.seed_default_database()
            with sqlite3.connect(working) as connection:
                connection.execute("INSERT INTO sample VALUES (8)")
            connection.close()
            database.seed_default_database()
        with sqlite3.connect(working) as connection:
            self.assertEqual(connection.execute("SELECT id FROM sample").fetchall(), [(7,), (8,)])
        connection.close()
        self.assertEqual(seed.read_bytes(), original)

    def test_initialization_and_repeatability(self):
        self.assertEqual(migrations.migrate(self.engine), [1, 2, 3, 4, 5])
        self.assertEqual(migrations.migrate(self.engine), [])
        self.assertEqual(set(inspect(self.engine).get_table_names()), {
            "incidents", "emergency_recovery_plans", "emergency_recovery_tasks",
            "schema_migrations", *migrations.MIGRATIONS[1], *migrations.MIGRATIONS[2], *migrations.MIGRATIONS[3], *migrations.MIGRATIONS[4], *migrations.MIGRATIONS[5],
        })
        with self.engine.connect() as connection:
            self.assertEqual(list(connection.scalars(select(migrations.ledger.c.version).order_by(migrations.ledger.c.version))), [1, 2, 3, 4, 5])

    def test_additive_migration_preserves_legacy_incident_plan_and_task(self):
        with self.engine.begin() as connection:
            for table in migrations.LEGACY_TABLES:
                table.create(connection)
        with transaction(self.engine) as session:
            session.add(Incident(id=41, description="Synthetic report", incident_category="phishing",
                                 risk_level="medium"))
            session.flush()
            plan = RecoveryPlan(id=42, incident_id=41, category="phishing", answers={"a": "yes"})
            plan.tasks.append(RecoveryTask(
                task_id="fixture_task", title="Fixture", description="Synthetic", priority="high",
                reason="Synthetic", task_order=0, completed=True,
            ))
            session.add(plan)
        self.assertEqual(migrations.migrate(self.engine), [1, 2, 3, 4, 5])
        with transaction(self.engine, write=False) as session:
            self.assertEqual(session.get(Incident, 41).description, "Synthetic report")
            plan = session.get(RecoveryPlan, 42)
            self.assertEqual(plan.answers, {"a": "yes"})
            self.assertTrue(plan.tasks[0].completed)

    def test_failed_migration_rolls_back_ddl_and_can_be_retried(self):
        with patch.dict(migrations.MIGRATIONS, {1: ("detection_results", "missing_table")}):
            with self.assertLogs(migrations.logger, level="ERROR"), self.assertRaises(KeyError):
                migrations.migrate(self.engine)
        self.assertEqual(inspect(self.engine).get_table_names(), [])
        self.assertEqual(migrations.migrate(self.engine), [1, 2, 3, 4, 5])

    def test_incompatible_legacy_schema_is_detected(self):
        with self.engine.begin() as connection:
            connection.exec_driver_sql("CREATE TABLE incidents (id INTEGER PRIMARY KEY)")
            connection.exec_driver_sql("INSERT INTO incidents VALUES (99)")
        with self.assertLogs(migrations.logger, level="ERROR"), self.assertRaisesRegex(
            RuntimeError, "Incompatible"
        ):
            migrations.migrate(self.engine)
        with self.engine.connect() as connection:
            self.assertEqual(connection.exec_driver_sql("SELECT id FROM incidents").scalar(), 99)
        self.assertEqual(inspect(self.engine).get_table_names(), ["incidents"])

    def test_foreign_keys_and_rollback(self):
        migrations.migrate(self.engine)
        with self.assertRaises(IntegrityError), transaction(self.engine) as session:
            session.add(RecoveryPlan(incident_id=999, category="phishing"))
        with self.assertRaises(RuntimeError), transaction(self.engine) as session:
            create_detection(session, EXAMPLES["url_phishing"])
            raise RuntimeError("roll back callers' changes including savepoints")
        with transaction(self.engine, write=False) as session:
            self.assertEqual(list_detections(session, mode="actual"), [])
            self.assertEqual(list(session.scalars(select(models.DetectionEvidence))), [])


class RepositoryTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory(prefix=".test-db-", dir=ROOT / "backend")
        self.addCleanup(directory.cleanup)
        self.engine = build_engine(f"sqlite:///{Path(directory.name) / 'isolated.db'}")
        self.addCleanup(self.engine.dispose)
        migrations.migrate(self.engine)
        with transaction(self.engine) as session:
            for incident_id in (41, 42):
                session.add(Incident(id=incident_id, description="Same synthetic description",
                                     incident_category="phishing", risk_level="medium"))

    def test_duplicate_results_and_idempotent_persistence(self):
        payload = EXAMPLES["url_phishing"]
        with transaction(self.engine) as session:
            row, created = create_detection(session, payload)
            self.assertTrue(created)
            self.assertEqual(create_detection(session, payload), (row, False))
            with self.assertRaisesRegex(RepositoryError, "idempotency_conflict"):
                create_detection(session, payload | {"verdict": "benign"})
            with self.assertRaisesRegex(RepositoryError, "detection_conflict"):
                create_detection(session, payload | {"idempotency_key": "another-key"})
        with transaction(self.engine, write=False) as session:
            self.assertEqual(len(list_detections(session, mode="actual")), 1)

    def test_concurrent_identical_delivery_creates_one_result(self):
        def deliver(_):
            with transaction(self.engine) as session:
                return create_detection(session, EXAMPLES["url_phishing"])[1]

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(list(pool.map(deliver, range(2))), [True, False])

    def test_evidence_links_and_response_serialization(self):
        payload = EXAMPLES["url_phishing"]
        with transaction(self.engine) as session:
            create_detection(session, payload)
        with transaction(self.engine, write=False) as session:
            row = get_detection(session, payload["result_id"], mode="actual")
            restored = serialize_response(detection_payload(session, row))
            self.assertEqual(restored["evidence"][0]["evidence_id"], "artifact-001")
            self.assertEqual(restored["indicators"][0]["evidence_ids"], ["artifact-001"])
            self.assertEqual(restored["observed_at"], payload["observed_at"])
            self.assertEqual(restored["detector_risk"], payload["detector_risk"])
            self.assertEqual(restored["indicators"][0]["explanation"],
                             "Detector reported signal HOST_LOOKALIKE.")

    def test_actual_and_simulated_reads_are_scoped(self):
        actual, simulated = EXAMPLES["url_phishing"], EXAMPLES["simulated_ransomware"]
        with transaction(self.engine) as session:
            create_detection(session, actual)
            create_detection(session, simulated)
            self.assertEqual([row.result_id for row in list_detections(session, mode="actual")],
                             [actual["result_id"]])
            self.assertEqual([row.result_id for row in list_detections(
                session, mode="simulated", simulation_id=simulated["simulation_id"]
            )], [simulated["result_id"]])
            self.assertIsNone(get_detection(session, simulated["result_id"], mode="actual"))
            self.assertEqual(list_detections(session, mode="simulated", simulation_id="other"), [])
            with self.assertRaises(ValidationError):
                list_detections(session, mode="simulated")

    def test_mapping_requires_explicit_linkage_and_detects_conflicts(self):
        payload = {"schema_version": "1.0", "legacy_report_id": "CFA-A1B2C3D4",
                   "incident_id": 41, "linkage_kind": "intake_receipt", "linkage_ref": "receipt-1"}
        with transaction(self.engine) as session:
            self.assertIsNone(get_incident_mapping(session, payload["legacy_report_id"]))
            with self.assertRaisesRegex(RepositoryError, "linkage_not_verified"):
                create_incident_mapping(session, payload, verify_linkage=lambda link: False)
            with self.assertRaisesRegex(RepositoryError, "incident_not_found"):
                create_incident_mapping(session, payload | {"incident_id": 99},
                                        verify_linkage=lambda link: True)
            row, created = create_incident_mapping(
                session, payload, verify_linkage=lambda link: link.linkage_ref == "receipt-1"
            )
            self.assertTrue(created)
            self.assertEqual(create_incident_mapping(
                session, payload, verify_linkage=lambda link: False
            ), (row, False))
            with self.assertRaisesRegex(RepositoryError, "incident_mapping_conflict"):
                create_incident_mapping(session, payload | {"incident_id": 42},
                                        verify_linkage=lambda link: True)
        with transaction(self.engine, write=False) as session:
            self.assertEqual(get_incident_mapping(session, payload["legacy_report_id"]).incident_id, 41)

    def test_incident_deletion_preserves_mapping_tombstone(self):
        payload = {"schema_version": "1.0", "legacy_report_id": "CFA-11111111",
                   "incident_id": 41, "linkage_kind": "reviewed_backfill", "linkage_ref": "review-1"}
        with transaction(self.engine) as session:
            create_incident_mapping(session, payload, verify_linkage=lambda link: True)
            create_detection(session, EXAMPLES["url_phishing"] | {"incident_id": 41})
            session.delete(session.get(Incident, 41))
        with transaction(self.engine) as session:
            self.assertIsNone(get_incident_mapping(session, payload["legacy_report_id"]).incident_id)
            self.assertIsNone(get_detection(session, EXAMPLES["url_phishing"]["result_id"],
                                            mode="actual").incident_id)
            with self.assertRaisesRegex(RepositoryError, "incident_mapping_conflict"):
                create_incident_mapping(session, payload | {"incident_id": 42},
                                        verify_linkage=lambda link: True)

    def test_timeline_checks_incident_and_provenance(self):
        payload = EXAMPLES["simulated_ransomware"]
        entry = {"schema_version": "1.0", "event_id": "event-1", "incident_id": 41,
                 "code": "FINDING_RECORDED", "occurred_at": payload["observed_at"],
                 "mode": "simulated", "simulation_id": payload["simulation_id"],
                 "detection_id": payload["result_id"]}
        with transaction(self.engine) as session:
            create_detection(session, payload | {"incident_id": 41})
            for changes in (
                {"incident_id": 42}, {"mode": "actual", "simulation_id": None},
                {"simulation_id": "other"},
            ):
                with self.assertRaisesRegex(RepositoryError, "timeline_detection_mismatch"):
                    record_timeline_event(session, entry | changes)
            record_timeline_event(session, entry)
        with transaction(self.engine, write=False) as session:
            self.assertEqual(list_timeline(session, 41, mode="actual"), [])
            events = list_timeline(session, 41, mode="simulated", simulation_id=entry["simulation_id"])
            self.assertEqual([event.event_id for event in events], ["event-1"])

    def test_backup_and_restoration_consistency(self):
        restoration = EXAMPLES["backup_restoration"]
        verification = restoration["verification"]
        scope = {"mode": "simulated", "simulation_id": restoration["simulation_id"]}
        with transaction(self.engine) as session:
            store_backup_verification(session, verification, **scope)
            with self.assertRaises(ValidationError):
                store_restoration(session, restoration | {"restored_copy_id": "different-copy"})
            with self.assertRaisesRegex(RepositoryError, "verification_conflict"):
                store_restoration(session, restoration | {"verification": verification | {
                    "checked_at": "2026-12-11T11:01:00Z"
                }})
            with self.assertRaises(RepositoryError):
                store_restoration(session, restoration | {"mode": "actual", "simulation_id": None})
            row = store_restoration(session, restoration)
            self.assertEqual(row.verification_id, verification["verification_id"])
        with transaction(self.engine, write=False) as session:
            self.assertIsNone(get_backup_verification(session, verification["verification_id"],
                                                       mode="actual"))
            self.assertEqual(get_backup_verification(
                session, verification["verification_id"], **scope
            ).restored_copy_id, restoration["restored_copy_id"])
            self.assertEqual(get_restoration(session, restoration["restoration_id"], **scope).status,
                             "completed")

    def test_invalid_payload_rejected_safely_and_authorization_fails_closed(self):
        with self.assertRaisesRegex(RepositoryError, "forbidden"):
            with authorized_transaction(lambda: False, db_engine=self.engine):
                self.fail("unauthorized access reached the repository")
        with self.assertRaisesRegex(RepositoryError, "^invalid_payload$"):
            with authorized_transaction(lambda: True, db_engine=self.engine) as session:
                create_detection(session, EXAMPLES["url_phishing"] | {"private_data": "synthetic"})
        with transaction(self.engine, write=False) as session:
            self.assertEqual(list_detections(session, mode="actual"), [])
