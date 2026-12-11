"""Unified threat intelligence for trusted internal platform callers."""

from collections import Counter
from typing import Literal

from pydantic import Field

from backend.contracts import (
    FindingProvenance,
    IncidentId,
    SafeId,
    detection_result_adapter,
)
from backend.database import engine
from backend.platform_repository import (
    RepositoryError,
    create_detection,
    detection_payload,
    get_detection,
    list_detections,
)
from backend.platform_service import authorized_transaction


CATEGORIES = ("phishing", "email", "malware", "ransomware")
VERDICTS = ("benign", "suspicious", "malicious", "inconclusive")
STATUSES = ("completed", "partial", "failed")
SEVERITIES = ("low", "medium", "high", "critical")


class IntelligenceQuery(FindingProvenance):
    category: Literal[
        "phishing", "email", "malware", "ransomware"
    ] | None = None
    verdict: Literal[
        "benign", "suspicious", "malicious", "inconclusive"
    ] | None = None
    status: Literal[
        "completed", "partial", "failed"
    ] | None = None
    incident_id: IncidentId | None = None
    detector_name: SafeId | None = None
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=100, ge=1, le=500)


class UnifiedThreatIntelligence:
    """Validate, persist and retrieve standardized detector findings.

    Authorization callbacks must be supplied by trusted application code.
    They must authorize the requested operation and complete resource scope.
    This service does not implement authentication or public API routes.
    """

    def __init__(self, db_engine=engine):
        self.db_engine = db_engine

    @staticmethod
    def _query(query):
        return IntelligenceQuery.model_validate(query)

    @staticmethod
    def _matches(row, query):
        return (
            (query.category is None or row.category == query.category)
            and (query.verdict is None or row.verdict == query.verdict)
            and (query.status is None or row.status == query.status)
            and (
                query.incident_id is None
                or row.incident_id == query.incident_id
            )
            and (
                query.detector_name is None
                or row.detector_name == query.detector_name
            )
        )

    def _rows(self, session, query):
        rows = list_detections(
            session,
            mode=query.mode,
            simulation_id=query.simulation_id,
        )
        return [row for row in rows if self._matches(row, query)]

    def ingest(self, payload, *, authorize, principal=None):
        """Validate and persist a single finding atomically."""
        with authorized_transaction(
            authorize, db_engine=self.db_engine
        ) as session:
            validated = detection_result_adapter.validate_python(payload)

            row, created = create_detection(session, validated, principal=principal)

            return {
                "schema_version": "1.0",
                "status": "accepted" if created else "duplicate",
                "created": created,
                "result": detection_payload(
                    session, row
                ).model_dump(mode="json"),
            }

    def ingest_batch(self, payloads, *, authorize):
        """Persist a bounded batch in one transaction.

        All entries must share one provenance scope.
        Any invalid or conflicting entry rolls back the entire batch.
        """
        with authorized_transaction(
            authorize, db_engine=self.db_engine
        ) as session:
            if not isinstance(payloads, list):
                raise RepositoryError("invalid_batch")

            if not 1 <= len(payloads) <= 100:
                raise RepositoryError("invalid_batch_size")

            validated = [
                detection_result_adapter.validate_python(payload)
                for payload in payloads
            ]

            scopes = {
                (result.mode, result.simulation_id)
                for result in validated
            }

            if len(scopes) != 1:
                raise RepositoryError("mixed_provenance_batch")

            results = []

            for result in validated:
                row, created = create_detection(session, result)
                results.append({
                    "created": created,
                    "status": "accepted" if created else "duplicate",
                    "result": detection_payload(
                        session, row
                    ).model_dump(mode="json"),
                })

            created_count = sum(
                item["created"] for item in results
            )

            return {
                "schema_version": "1.0",
                "total": len(results),
                "created": created_count,
                "duplicates": len(results) - created_count,
                "results": results,
            }

    def get_result(
        self, result_id, *, mode, authorize, simulation_id=None
    ):
        """Retrieve one result without crossing provenance scopes."""
        with authorized_transaction(
            authorize, db_engine=self.db_engine, write=False
        ) as session:
            row = get_detection(
                session,
                result_id,
                mode=mode,
                simulation_id=simulation_id,
            )

            if row is None:
                raise RepositoryError("detection_not_found")

            return detection_payload(
                session, row
            ).model_dump(mode="json")

    def search(self, query, *, authorize):
        """Return filtered, paginated intelligence records."""
        with authorized_transaction(
            authorize, db_engine=self.db_engine, write=False
        ) as session:
            query = self._query(query)
            rows = self._rows(session, query)
            page = rows[query.offset:query.offset + query.limit]

            return {
                "schema_version": "1.0",
                "mode": query.mode,
                "simulation_id": query.simulation_id,
                "total": len(rows),
                "offset": query.offset,
                "limit": query.limit,
                "results": [
                    detection_payload(session, row).model_dump(mode="json")
                    for row in page
                ],
            }

    def summarize(self, query, *, authorize):
        """Calculate descriptive statistics from stored findings.

        Native severity counts are not platform risk assessments.
        Unknown scores remain unknown rather than becoming zero.
        """
        with authorized_transaction(
            authorize, db_engine=self.db_engine, write=False
        ) as session:
            query = self._query(query)
            rows = self._rows(session, query)

            categories = Counter(row.category for row in rows)
            verdicts = Counter(row.verdict for row in rows)
            statuses = Counter(row.status for row in rows)

            scored = [
                row for row in rows
                if row.detector_risk is not None
            ]

            severity = Counter(
                row.detector_risk["severity"]
                for row in scored
            )

            return {
                "schema_version": "1.0",
                "mode": query.mode,
                "simulation_id": query.simulation_id,
                "total_findings": len(rows),
                "by_category": {
                    key: categories[key] for key in CATEGORIES
                },
                "by_verdict": {
                    key: verdicts[key] for key in VERDICTS
                },
                "by_status": {
                    key: statuses[key] for key in STATUSES
                },
                "detector_native_severity": {
                    key: severity[key] for key in SEVERITIES
                },
                "native_score_available": len(scored),
                "native_score_unavailable": len(rows) - len(scored),
                "linked_findings": sum(
                    row.incident_id is not None for row in rows
                ),
                "unlinked_findings": sum(
                    row.incident_id is None for row in rows
                ),
                "platform_risk_calculated": False,
            }