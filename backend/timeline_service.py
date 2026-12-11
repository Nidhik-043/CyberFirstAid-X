"""Persistent incident timelines using the existing platform tables."""

from collections import Counter

from backend.contracts import FindingProvenance
from backend.database import engine
from backend.models import Incident
from backend.platform_models import IncidentTimelineEvent

from backend.platform_repository import (
    RepositoryError,
    TimelineEntry,
    record_timeline_event,
    list_timeline,
    get_detection,
    detection_payload,
)

from backend.platform_service import authorized_transaction

from backend.timeline_engine import (
    validate_event,
    serialize_event,
    detection_events,
    utc_timestamp,
)

from backend.timeline_policy import (
    POLICY_ID,
    POLICY_VERSION,
    EVENT_GROUPS,
    MAX_PAGE_SIZE,
    MAX_BATCH_SIZE,
)


class IncidentTimelineService:

    def __init__(self, db_engine=engine):
        self.db_engine = db_engine

    @staticmethod
    def _require_incident(session, incident_id):
        if type(incident_id) is not int or incident_id <= 0:
            raise RepositoryError("invalid_incident_id")

        if session.get(Incident, incident_id) is None:
            raise RepositoryError("incident_not_found")

    @staticmethod
    def _scope(mode, simulation_id):
        return FindingProvenance(
            schema_version="1.0",
            mode=mode,
            simulation_id=simulation_id,
        )

    @staticmethod
    def _same_event(row, entry):
        return (
            row.incident_id == entry.incident_id
            and row.code == entry.code
            and row.mode == entry.mode
            and row.simulation_id == entry.simulation_id
            and row.detection_id == entry.detection_id
            and utc_timestamp(row.occurred_at)
                == entry.occurred_at
        )

    def _record(self, session, payload):
        try:
            entry = validate_event(payload)
        except ValueError:
            raise RepositoryError("invalid_timeline_event") from None

        self._require_incident(
            session, entry.incident_id
        )

        if entry.detection_id is not None:
            detection = get_detection(
                session,
                entry.detection_id,
                mode=entry.mode,
                simulation_id=entry.simulation_id,
            )

            if (
                detection is None
                or detection.incident_id != entry.incident_id
            ):
                raise RepositoryError(
                    "timeline_detection_mismatch"
                )

        existing = session.get(
            IncidentTimelineEvent,
            entry.event_id,
        )

        if existing is not None:
            if not self._same_event(existing, entry):
                raise RepositoryError("timeline_event_conflict")

            return {
                "created": False,
                "event": serialize_event(existing),
            }

        try:
            row = record_timeline_event(session, entry)
        except RepositoryError as error:
            if error.code != "record_conflict":
                raise

            existing = session.get(
                IncidentTimelineEvent,
                entry.event_id,
            )

            if (
                existing is None
                or not self._same_event(existing, entry)
            ):
                raise RepositoryError(
                    "timeline_event_conflict"
                ) from None

            return {
                "created": False,
                "event": serialize_event(existing),
            }

        return {
            "created": True,
            "event": serialize_event(row),
        }

    def record_event(self, payload, *, authorize):
        """Record a confirmed event from a trusted caller.

        The caller must verify the underlying action and
        authorize the specific incident and provenance scope.
        """

        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
            write=True,
        ) as session:

            return self._record(session, payload)

    def record_batch(self, payloads, *, authorize):
        """Atomically record events for one incident and scope."""

        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
            write=True,
        ) as session:

            if (
                not isinstance(payloads, list)
                or not 1 <= len(payloads) <= MAX_BATCH_SIZE
            ):
                raise RepositoryError("invalid_timeline_batch")

            entries = [
                TimelineEntry.model_validate(payload)
                for payload in payloads
            ]

            scopes = {
                (
                    entry.incident_id,
                    entry.mode,
                    entry.simulation_id,
                )
                for entry in entries
            }

            if len(scopes) != 1:
                raise RepositoryError("mixed_timeline_scope")

            results = [
                self._record(session, entry)
                for entry in entries
            ]

            return {
                "total": len(results),
                "created": sum(
                    item["created"] for item in results
                ),
                "duplicates": sum(
                    not item["created"] for item in results
                ),
                "results": results,
            }

    def sync_detection(
        self,
        result_id,
        *,
        mode,
        authorize,
        simulation_id=None,
    ):
        """Record timeline events for a confirmed stored finding."""

        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
            write=True,
        ) as session:

            scope = self._scope(mode, simulation_id)

            row = get_detection(
                session,
                result_id,
                mode=scope.mode,
                simulation_id=scope.simulation_id,
            )

            if row is None:
                raise RepositoryError("detection_not_found")

            if row.incident_id is None:
                raise RepositoryError(
                    "unconfirmed_incident_membership"
                )

            events = detection_events(
                detection_payload(session, row)
            )

            results = [
                self._record(session, entry)
                for entry in events
            ]

            return {
                "result_id": result_id,
                "incident_id": row.incident_id,
                "mode": scope.mode,
                "simulation_id": scope.simulation_id,
                "created": sum(
                    item["created"] for item in results
                ),
                "duplicates": sum(
                    not item["created"] for item in results
                ),
                "events": [
                    item["event"] for item in results
                ],
            }

    def get_timeline(
        self,
        incident_id,
        *,
        mode,
        authorize,
        simulation_id=None,
        group=None,
        offset=0,
        limit=50,
    ):
        """Read chronological events from an authorized scope."""

        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
            write=False,
        ) as session:

            self._require_incident(session, incident_id)

            scope = self._scope(mode, simulation_id)

            if (
                type(offset) is not int
                or offset < 0
                or type(limit) is not int
                or not 1 <= limit <= MAX_PAGE_SIZE
            ):
                raise RepositoryError("invalid_pagination")

            if group is not None and group not in (
                EVENT_GROUPS | {"other"}
            ):
                raise RepositoryError("invalid_event_group")

            rows = list_timeline(
                session,
                incident_id,
                mode=scope.mode,
                simulation_id=scope.simulation_id,
            )

            events = [
                serialize_event(row) for row in rows
            ]

            if group is not None:
                events = [
                    event for event in events
                    if event["group"] == group
                ]

            counts = Counter(
                event["group"] for event in events
            )

            return {
                "schema_version": "1.0",
                "policy_id": POLICY_ID,
                "policy_version": POLICY_VERSION,
                "incident_id": incident_id,
                "mode": scope.mode,
                "simulation_id": scope.simulation_id,
                "total": len(events),
                "offset": offset,
                "limit": limit,
                "by_group": dict(sorted(counts.items())),
                "first_event_at": (
                    events[0]["occurred_at"]
                    if events else None
                ),
                "last_event_at": (
                    events[-1]["occurred_at"]
                    if events else None
                ),
                "events": events[offset:offset + limit],
            }