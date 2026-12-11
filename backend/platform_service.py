"""Internal service boundary for future authenticated platform callers."""

import logging
from contextlib import contextmanager

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from backend.database import engine, transaction
from backend.platform_repository import RepositoryError


logger = logging.getLogger(__name__)


@contextmanager
def authorized_transaction(authorize, *, db_engine=engine, write=True):
    """Supply a trusted zero-argument check for this operation and resource scope."""
    if authorize() is not True:
        raise RepositoryError("forbidden")
    try:
        with transaction(db_engine, write=write) as session:
            yield session
    except ValidationError:
        raise RepositoryError("invalid_payload") from None
    except SQLAlchemyError:
        logger.error("platform_database_error", extra={"event_code": "platform_database_error"})
        raise RepositoryError("database_error") from None


def serialize_response(contract):
    """Return JSON-compatible data from a validated contract model."""
    return contract.model_dump(mode="json")
