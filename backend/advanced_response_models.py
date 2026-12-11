from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, JSON, String
from backend.database import Base
from backend.platform_models import utc_now


class AdvancedResponsePlan(Base):
    __tablename__ = "advanced_response_plans"

    incident_id = Column(
        Integer,
        ForeignKey("managed_incidents.incident_id", ondelete="CASCADE"),
        primary_key=True,
    )

    policy_version = Column(String(20), nullable=False)
    mode = Column(String(20), nullable=False)
    simulation_id = Column(String(128), nullable=True)
    severity = Column(String(20), nullable=False)
    answers = Column(JSON, nullable=False)
    finding_ids = Column(JSON, nullable=False)
    limitations = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class AdvancedResponseTask(Base):
    __tablename__ = "advanced_response_tasks"

    incident_id = Column(
        Integer,
        ForeignKey("advanced_response_plans.incident_id", ondelete="CASCADE"),
        primary_key=True,
    )

    task_id = Column(String(128), primary_key=True)
    title = Column(String(200), nullable=False)
    instructions = Column(String(2000), nullable=False)
    priority = Column(String(20), nullable=False)
    reason = Column(String(500), nullable=False)
    active = Column(Boolean, nullable=False, default=True)
    completed = Column(Boolean, nullable=False, default=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)