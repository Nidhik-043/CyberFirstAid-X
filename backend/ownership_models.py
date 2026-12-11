"""Additive guest-session and record ownership models."""

from sqlalchemy import Column, String, Integer, ForeignKey
from backend.database import Base


class GuestSession(Base):
    __tablename__ = "guest_sessions"

    id = Column(String(36), primary_key=True)
    token_hash = Column(String(64), unique=True, nullable=False)
    created_at = Column(Integer, nullable=False)
    expires_at = Column(Integer, nullable=False, index=True)
    revoked_at = Column(Integer, nullable=True)


class IncidentOwnership(Base):
    __tablename__ = "incident_ownership"

    incident_id = Column(
        Integer,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        primary_key=True,
    )

    owner_key = Column(String(48), nullable=False, index=True)


class DetectionOwnership(Base):
    __tablename__ = "detection_ownership"

    result_id = Column(
        String(128),
        ForeignKey("detection_results.result_id", ondelete="CASCADE"),
        primary_key=True,
    )

    owner_key = Column(String(48), nullable=False, index=True)