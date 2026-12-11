"""Server-verified session identities and ownership utilities."""

import time
import uuid

from dataclasses import dataclass
from sqlalchemy import select

from backend.database import engine, transaction
from backend.auth_service import AuthService, AuthError
from backend.auth_security import generate_session_token, token_digest
from backend.ownership_models import (
    GuestSession,
    IncidentOwnership,
    DetectionOwnership,
)
from backend.models import Incident
from backend.platform_models import DetectionRecord
from backend.platform_repository import RepositoryError


GUEST_SESSION_SECONDS = 2 * 60 * 60


@dataclass(frozen=True)
class Principal:
    kind: str
    identifier: str

    @property
    def owner_key(self):
        return f"{self.kind}:{self.identifier}"


class SessionService:

    def __init__(self, db_engine=engine):
        self.engine = db_engine
        self.auth = AuthService(db_engine)

    def create_guest(self):
        token = generate_session_token()
        now = int(time.time())

        with transaction(self.engine) as session:
            guest = GuestSession(
                id=str(uuid.uuid4()),
                token_hash=token_digest(token),
                created_at=now,
                expires_at=now + GUEST_SESSION_SECONDS,
            )

            session.add(guest)
            session.flush()

            return {
                "access_token": token,
                "token_type": "bearer",
                "session_type": "guest",
                "expires_at": guest.expires_at,
            }

    def resolve(self, token):
        try:
            account = self.auth.authenticate(token)
            return Principal("user", account["id"])
        except AuthError:
            pass

        try:
            digest = token_digest(token)
        except ValueError:
            raise AuthError("invalid_session") from None

        with transaction(self.engine, write=False) as session:
            guest = session.scalar(
                select(GuestSession).where(
                    GuestSession.token_hash == digest
                )
            )

            if (
                guest is None
                or guest.revoked_at is not None
                or guest.expires_at <= int(time.time())
            ):
                raise AuthError("invalid_session")

            return Principal("guest", guest.id)

    def revoke_guest(self, token):
        principal = self.resolve(token)

        if principal.kind != "guest":
            raise AuthError("invalid_session")

        with transaction(self.engine) as session:
            guest = session.get(
                GuestSession, principal.identifier
            )

            if guest is not None:
                guest.revoked_at = int(time.time())

        return {"success": True}


def bind_incident(session, incident_id, principal):
    if session.get(Incident, incident_id) is None:
        raise RepositoryError("incident_not_found")

    current = session.get(IncidentOwnership, incident_id)

    if current is not None:
        if current.owner_key != principal.owner_key:
            raise RepositoryError("incident_not_found")
        return current

    row = IncidentOwnership(
        incident_id=incident_id,
        owner_key=principal.owner_key,
    )

    session.add(row)
    session.flush()
    return row


def bind_detection(session, result_id, principal):
    if session.get(DetectionRecord, result_id) is None:
        raise RepositoryError("detection_not_found")

    current = session.get(DetectionOwnership, result_id)

    if current is not None:
        if current.owner_key != principal.owner_key:
            raise RepositoryError("detection_not_found")
        return current

    row = DetectionOwnership(
        result_id=result_id,
        owner_key=principal.owner_key,
    )

    session.add(row)
    session.flush()
    return row


def require_incident_owner(session, incident_id, principal):
    row = session.get(IncidentOwnership, incident_id)

    if row is None or row.owner_key != principal.owner_key:
        raise RepositoryError("incident_not_found")

    return row


def require_detection_owner(session, result_id, principal):
    row = session.get(DetectionOwnership, result_id)

    if row is None or row.owner_key != principal.owner_key:
        raise RepositoryError("detection_not_found")

    return row


def owned_incident_ids(principal):
    return select(IncidentOwnership.incident_id).where(
        IncidentOwnership.owner_key == principal.owner_key
    )


def owned_detection_ids(principal):
    return select(DetectionOwnership.result_id).where(
        DetectionOwnership.owner_key == principal.owner_key
    )


def require_assignment_ownership(
    session, incident_id, result_id, principal
):
    require_incident_owner(session, incident_id, principal)
    require_detection_owner(session, result_id, principal)