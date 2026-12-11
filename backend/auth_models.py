"""Account and authentication session database models."""

from sqlalchemy import Column, String, Integer, Boolean, ForeignKey
from backend.database import Base


class UserAccount(Base):
    __tablename__ = "user_accounts"

    id = Column(String(36), primary_key=True)
    email = Column(String(254), nullable=False, unique=True, index=True)
    display_name = Column(String(100), nullable=False)
    password_hash = Column(String(512), nullable=False)
    active = Column(Boolean, nullable=False, default=True)
    created_at = Column(Integer, nullable=False)


class AuthSession(Base):
    __tablename__ = "auth_sessions"

    token_hash = Column(String(64), primary_key=True)

    user_id = Column(
        String(36),
        ForeignKey("user_accounts.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    created_at = Column(Integer, nullable=False)
    expires_at = Column(Integer, nullable=False, index=True)
    revoked_at = Column(Integer, nullable=True)