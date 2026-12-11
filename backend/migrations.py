"""Versioned additive migrations. Run with python -m backend.migrations."""

import logging
from pathlib import Path

from sqlalchemy import Column, DateTime, Integer, MetaData, Table, inspect, select

from backend.database import (
    Base, configured_url, database_url, engine, seed_default_database,
)
from backend.emergency import models as recovery_models
from backend.models import Incident
from backend.platform_models import utc_now

# Import registers the additive tables before their names are resolved.
from backend import platform_models  # registers platform tables
from backend import incident_management_models


logger = logging.getLogger(__name__)
ledger = Table(
    "schema_migrations", MetaData(),
    Column("version", Integer, primary_key=True),
    Column("applied_at", DateTime(timezone=True), nullable=False, default=utc_now),
)
LEGACY_TABLES = (
    Incident.__table__, recovery_models.RecoveryPlan.__table__,
    recovery_models.RecoveryTask.__table__,
)
MIGRATIONS = {
    1: (
        "detection_results", "detection_evidence_refs", "threat_indicators",
        "indicator_evidence_links", "legacy_incident_mappings",
        "incident_timeline_events", "backup_verifications", "restorations",
    ),
}


MIGRATIONS[2] = (
    "managed_incidents",
    "reviewed_finding_assignments",
)



from backend import advanced_response_models

MIGRATIONS[3] = (
    "advanced_response_plans",
    "advanced_response_tasks",
)


from backend import auth_models

MIGRATIONS[4] = (
    "user_accounts",
    "auth_sessions",
)


from backend import ownership_models

MIGRATIONS[5] = (
    "guest_sessions",
    "incident_ownership",
    "detection_ownership",
)


def _create_tables(connection, table_names):
    for name in table_names:
        Base.metadata.tables[name].create(connection, checkfirst=True)


def _verify_columns(connection, tables):
    inspector = inspect(connection)
    for table in tables:
        existing = {column["name"] for column in inspector.get_columns(table.name)}
        if set(table.columns.keys()) - existing:
            raise RuntimeError(f"Incompatible database table: {table.name}")


def migrate(db_engine):
    """Create missing legacy tables and apply pending versions atomically."""
    dialect = db_engine.dialect.name
    filename = db_engine.url.database
    if dialect == "sqlite" and filename not in {None, "", ":memory:"}:
        if not Path(filename).is_absolute():
            raise ValueError("Use build_engine to resolve SQLite paths before migrating")
    database_url(db_engine.url)
    if dialect not in {"sqlite", "postgresql"}:
        raise ValueError("Migrations require SQLite or PostgreSQL")
    try:
        with db_engine.connect() as connection:
            connection = connection.execution_options(sqlite_begin="immediate")
            with connection.begin():
                if dialect == "postgresql":
                    connection.exec_driver_sql("SELECT pg_advisory_xact_lock(25016203)")
                if dialect == "sqlite" and connection.exec_driver_sql("PRAGMA foreign_keys").scalar() != 1:
                    raise ValueError("Use build_engine to enable SQLite foreign keys")
                ledger.create(connection, checkfirst=True)
                applied = set(connection.scalars(select(ledger.c.version)))
                if applied - MIGRATIONS.keys() or applied != set(range(1, len(applied) + 1)):
                    raise RuntimeError("Database migration history is incompatible")
                _create_tables(connection, [table.name for table in LEGACY_TABLES])
                _verify_columns(connection, LEGACY_TABLES)
                pending = []
                for version, tables in MIGRATIONS.items():
                    if version not in applied:
                        _create_tables(connection, tables)
                        connection.execute(ledger.insert().values(version=version))
                        pending.append(version)
                    _verify_columns(connection, [Base.metadata.tables[name] for name in tables])
    except Exception:
        logger.error("database_migration_failed", extra={"event_code": "database_migration_failed"})
        raise
    for version in pending:
        logger.info("database_migrated", extra={"event_code": "database_migrated", "version": version})
    return pending


def initialize_database():
    if configured_url is None:
        seed_default_database()
    try:
        return migrate(engine)
    except Exception:
        raise RuntimeError("Database initialization failed. Check the configured working database.") from None


if __name__ == "__main__":
    initialize_database()
