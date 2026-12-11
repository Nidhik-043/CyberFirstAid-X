"""Authorized platform risk assessment of persisted findings."""

from collections import Counter

from backend.database import engine
from backend.platform_repository import (
    RepositoryError,
    get_detection,
    list_detections,
    detection_payload,
)
from backend.platform_service import authorized_transaction
from backend.risk_engine import assess_platform_risk
from backend.risk_policy import POLICY_ID, POLICY_VERSION
from backend.threat_intelligence import IntelligenceQuery


class PlatformRiskService:

    def __init__(self, db_engine=engine):
        self.db_engine = db_engine

    def assess_result(
        self,
        result_id,
        *,
        mode,
        authorize,
        simulation_id=None,
    ):
        """Assess one stored finding inside an authorized read."""

        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
            write=False,
        ) as session:

            row = get_detection(
                session,
                result_id,
                mode=mode,
                simulation_id=simulation_id,
            )

            if row is None:
                raise RepositoryError("detection_not_found")

            payload = detection_payload(session, row)

            return assess_platform_risk(
                payload
            ).model_dump(mode="json")

    def _assessments(self, session, query):
        rows = list_detections(
            session,
            mode=query.mode,
            simulation_id=query.simulation_id,
        )

        assessments = []

        for row in rows:
            if query.category is not None and row.category != query.category:
                continue

            if query.verdict is not None and row.verdict != query.verdict:
                continue

            if query.status is not None and row.status != query.status:
                continue

            if query.incident_id is not None and row.incident_id != query.incident_id:
                continue

            if query.detector_name is not None and row.detector_name != query.detector_name:
                continue

            payload = detection_payload(session, row)

            assessments.append(
                assess_platform_risk(payload)
            )

        return assessments

    def list_assessments(self, query, *, authorize):
        """Return paginated assessments of authorized findings."""

        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
            write=False,
        ) as session:

            query = IntelligenceQuery.model_validate(query)

            assessments = self._assessments(session, query)

            page = assessments[
                query.offset:query.offset + query.limit
            ]

            return {
                "schema_version": "1.0",
                "policy_id": POLICY_ID,
                "policy_version": POLICY_VERSION,
                "mode": query.mode,
                "simulation_id": query.simulation_id,
                "total": len(assessments),
                "offset": query.offset,
                "limit": query.limit,
                "results": [
                    item.model_dump(mode="json")
                    for item in page
                ],
            }

    def summarize(self, query, *, authorize):
        """Summarize finding-level risk without mixing provenance."""

        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
            write=False,
        ) as session:

            query = IntelligenceQuery.model_validate(query)

            assessments = self._assessments(session, query)

            counts = Counter(
                item.severity for item in assessments
            )

            scores = [
                item.score for item in assessments
                if item.score is not None
            ]

            return {
                "schema_version": "1.0",
                "policy_id": POLICY_ID,
                "policy_version": POLICY_VERSION,
                "mode": query.mode,
                "simulation_id": query.simulation_id,
                "total_findings": len(assessments),
                "by_severity": {
                    key: counts[key]
                    for key in (
                        "low", "medium", "high",
                        "critical", "unassessed",
                    )
                },
                "assessed_findings": len(scores),
                "unassessed_findings": (
                    len(assessments) - len(scores)
                ),
                "requires_review": sum(
                    item.needs_review
                    for item in assessments
                ),
                "highest_finding_score": (
                    max(scores) if scores else None
                ),
                "highest_finding_severity": (
                    max(
                        (
                            item for item in assessments
                            if item.score is not None
                        ),
                        key=lambda item: item.score,
                    ).severity
                    if scores else "unassessed"
                ),
                "average_finding_score": (
                    round(sum(scores) / len(scores), 2)
                    if scores else None
                ),
                "incident_risk_calculated": False,
                "platform_risk_calculated": True,
            }