"""Register existing owned assessments without duplicating incidents."""

from uuid import uuid4
from sqlalchemy import select

from backend.models import Incident
from backend.incident_management_models import ManagedIncident
from backend.incident_management_service import IncidentManagementService
from backend.ownership_models import IncidentOwnership
from backend.ownership_service import require_incident_owner


def register_assessed_incident(session, incident, principal):
    if principal is None:
        raise ValueError("Authentication required")

    require_incident_owner(session, incident.id, principal)

    existing = session.get(ManagedIncident, incident.id)

    if existing is not None:
        return existing

    metadata = ManagedIncident(
        incident_id=incident.id,
        public_id="CFA-X-" + uuid4().hex.upper(),
        mode="actual",
        simulation_id=None,
    )

    session.add(metadata)
    session.flush()

    IncidentManagementService()._event(
        session,
        metadata,
        "INCIDENT_CREATED",
        source_id=metadata.public_id,
    )

    return metadata


def register_owned_assessments(session, principal):
    if principal is None:
        return 0

    query = (
        select(Incident)
        .join(
            IncidentOwnership,
            IncidentOwnership.incident_id == Incident.id,
        )
        .outerjoin(
            ManagedIncident,
            ManagedIncident.incident_id == Incident.id,
        )
        .where(
            IncidentOwnership.owner_key == principal.owner_key,
            ManagedIncident.incident_id.is_(None),
        )
    )

    incidents = list(session.scalars(query))

    for incident in incidents:
        register_assessed_incident(session, incident, principal)

    return len(incidents)
