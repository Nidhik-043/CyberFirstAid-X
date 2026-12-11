"""Additive metadata for managed incidents and reviewed assignments."""

from sqlalchemy import (
    Column,
    String,
    Integer,
    DateTime,
    ForeignKey,
    CheckConstraint,
)

from backend.database import Base
from backend.platform_models import utc_now


class ManagedIncident(Base):
    __tablename__ = "managed_incidents"

    __table_args__ = (
        CheckConstraint(
            "(mode = 'actual' AND simulation_id IS NULL) OR "
            "(mode = 'simulated' AND simulation_id IS NOT NULL)"
        ),
    )

    incident_id = Column(
        Integer,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        primary_key=True,
    )

    public_id = Column(
        String(64),
        nullable=False,
        unique=True,
        index=True,
    )

    mode = Column(String(10), nullable=False, index=True)
    simulation_id = Column(String(128), index=True)

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )


class ReviewedFindingAssignment(Base):
    __tablename__ = "reviewed_finding_assignments"

    result_id = Column(
        String(128),
        ForeignKey("detection_results.result_id", ondelete="CASCADE"),
        primary_key=True,
    )

    incident_id = Column(
        Integer,
        ForeignKey("managed_incidents.incident_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    review_reference = Column(
        String(128),
        nullable=False,
    )

    assigned_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )