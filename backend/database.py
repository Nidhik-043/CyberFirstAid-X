"""Engine configuration and session boundaries for the existing and platform APIs."""

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile

from sqlalchemy import URL, create_engine, event, make_url
from sqlalchemy.orm import declarative_base, sessionmaker


BACKEND_DIR = Path(__file__).resolve().parent
TRACKED_DATABASE = BACKEND_DIR / "cyberfirstaid.db"
DEFAULT_DATABASE = BACKEND_DIR / ".runtime" / "cyberfirstaid.db"
DATABASE_ENV = "CYBERFIRSTAID_DATABASE_URL"
Base = declarative_base()


def database_url(value=None):
    url = make_url(value) if value is not None else URL.create(
        "sqlite+pysqlite", database=str(DEFAULT_DATABASE)
    )
    if url.get_backend_name() != "sqlite":
        return url
    if url.query.get("uri") or (url.database or "").startswith("file:"):
        raise ValueError("SQLite URI filenames are unsupported")
    if not url.database or url.database == ":memory:":
        return url
    path = (BACKEND_DIR / url.database).resolve()
    if path == TRACKED_DATABASE or (
        path.exists() and TRACKED_DATABASE.exists() and path.samefile(TRACKED_DATABASE)
    ):
        raise ValueError("Use a working copy of the tracked database")
    return url.set(database=str(path))


def build_engine(value=None):
    url = database_url(value)
    if url.get_backend_name() != "sqlite":
        return create_engine(url, hide_parameters=True)
    db_engine = create_engine(
        url, connect_args={"check_same_thread": False, "timeout": 15},
        hide_parameters=True,
    )

    @event.listens_for(db_engine, "connect")
    def configure_sqlite(connection, _record):
        connection.isolation_level = None
        connection.execute("PRAGMA foreign_keys=ON").close()

    @event.listens_for(db_engine, "begin")
    def begin_sqlite(connection):
        mode = connection.get_execution_options().get("sqlite_begin")
        connection.exec_driver_sql("BEGIN IMMEDIATE" if mode == "immediate" else "BEGIN")

    return db_engine


def seed_default_database():
    """Publish a private copy once, with the checked-in snapshot opened read-only."""
    database_url(URL.create("sqlite", database=str(DEFAULT_DATABASE)))
    if DEFAULT_DATABASE.exists():
        return
    DEFAULT_DATABASE.parent.mkdir(parents=True, exist_ok=True)
    if not TRACKED_DATABASE.is_file():
        return
    with NamedTemporaryFile(dir=DEFAULT_DATABASE.parent, suffix=".db", delete=False) as file:
        temporary = Path(file.name)
    try:
        source = sqlite3.connect(TRACKED_DATABASE.as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            destination = sqlite3.connect(temporary)
            try:
                source.backup(destination)
            finally:
                destination.close()
        finally:
            source.close()
        try:
            os.link(temporary, DEFAULT_DATABASE)
        except FileExistsError:
            pass
    finally:
        temporary.unlink()


configured_url = os.environ.get(DATABASE_ENV)
engine = build_engine(configured_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db():
    """FastAPI dependency for routes that manage their own commits."""
    with SessionLocal() as session:
        yield session


@contextmanager
def transaction(db_engine=engine, *, write=True):
    """Own the session and commit or roll back one unit of work."""
    with db_engine.connect() as connection:
        if write and connection.dialect.name == "sqlite":
            connection = connection.execution_options(sqlite_begin="immediate")
        with SessionLocal(bind=connection) as session, session.begin():
            yield session
