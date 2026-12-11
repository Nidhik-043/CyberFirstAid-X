"""Authorized incident correlation and incident risk queries."""

from backend.database import engine

from backend.platform_repository import (
    RepositoryError,
    get_detection,
    list_detections,
    detection_payload,
)

from backend.platform_service import authorized_transaction

from backend.threat_intelligence import IntelligenceQuery

from backend.correlation_engine import (
    correlate_findings,
    aggregate_incident_risk,
)

from backend.correlation_policy import (
    POLICY_ID,
    POLICY_VERSION,
    MAX_CORRELATION_FINDINGS,
    MAX_RETURNED_CANDIDATES,
)


class IncidentCorrelationService:

    def __init__(self, db_engine=engine):
        self.db_engine = db_engine

    def compare_results(
        self,
        first_id,
        second_id,
        *,
        mode,
        authorize,
        simulation_id=None,
    ):
        """Compare two stored results within one authorized scope."""

        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
            write=False,
        ) as session:

            first = get_detection(
                session,
                first_id,
                mode=mode,
                simulation_id=simulation_id,
            )

            second = get_detection(
                session,
                second_id,
                mode=mode,
                simulation_id=simulation_id,
            )

            if first is None or second is None:
                raise RepositoryError("detection_not_found")

            return correlate_findings(
                detection_payload(session, first),
                detection_payload(session, second),
            )

    def find_candidates(
        self,
        result_id,
        *,
        mode,
        authorize,
        simulation_id=None,
    ):
        """Find possible relationships to an existing result."""

        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
            write=False,
        ) as session:

            query = IntelligenceQuery.model_validate({
                "schema_version": "1.0",
                "mode": mode,
                "simulation_id": simulation_id,
            })

            target = get_detection(
                session,
                result_id,
                mode=query.mode,
                simulation_id=query.simulation_id,
            )

            if target is None:
                raise RepositoryError("detection_not_found")

            target_payload = detection_payload(
                session, target
            )

            rows = list_detections(
                session,
                mode=query.mode,
                simulation_id=query.simulation_id,
            )

            if len(rows) > MAX_CORRELATION_FINDINGS:
                raise RepositoryError("correlation_scope_too_large")

            matches = []

            for row in rows:
                if row.result_id == result_id:
                    continue

                comparison = correlate_findings(
                    target_payload,
                    detection_payload(session, row),
                )

                if comparison["status"] in {
                    "candidate",
                    "already_linked",
                    "conflict",
                }:
                    matches.append(comparison)

            priority = {
                "conflict": 0,
                "already_linked": 1,
                "candidate": 2,
            }

            matches.sort(
                key=lambda item: (
                    priority[item["status"]],
                    item["elapsed_seconds"],
                    item["second_result_id"],
                )
            )

            return {
                "schema_version": "1.0",
                "policy_id": POLICY_ID,
                "policy_version": POLICY_VERSION,
                "result_id": result_id,
                "mode": query.mode,
                "simulation_id": query.simulation_id,
                "total_matches": len(matches),
                "truncated": (
                    len(matches) > MAX_RETURNED_CANDIDATES
                ),
                "matches": matches[:MAX_RETURNED_CANDIDATES],
                "automatic_merge_performed": False,
            }

    def incident_summary(
        self,
        incident_id,
        *,
        mode,
        authorize,
        simulation_id=None,
    ):
        """Summarize findings already assigned to an incident."""

        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
            write=False,
        ) as session:

            query = IntelligenceQuery.model_validate({
                "schema_version": "1.0",
                "mode": mode,
                "simulation_id": simulation_id,
                "incident_id": incident_id,
            })

            rows = list_detections(
                session,
                mode=query.mode,
                simulation_id=query.simulation_id,
            )

            linked = [
                row for row in rows
                if row.incident_id == query.incident_id
            ]

            if not linked:
                raise RepositoryError("incident_findings_not_found")

            if len(linked) > MAX_CORRELATION_FINDINGS:
                raise RepositoryError("correlation_scope_too_large")

            return aggregate_incident_risk([
                detection_payload(session, row)
                for row in linked
            ])