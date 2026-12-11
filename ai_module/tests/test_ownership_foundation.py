import tempfile
import time
import unittest
from pathlib import Path

from sqlalchemy import inspect

from backend.database import build_engine, transaction
from backend.migrations import migrate
from backend.auth_service import AuthService, AuthError
from backend.auth_security import token_digest
from backend.ownership_models import GuestSession
from backend.ownership_service import (
    SessionService,
    require_incident_owner,
    require_detection_owner,
)
from backend.platform_repository import RepositoryError


class OwnershipFoundationTests(unittest.TestCase):

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        path = Path(temporary.name) / "ownership.db"

        self.engine = build_engine(
            "sqlite:///" + path.as_posix()
        )

        self.addCleanup(self.engine.dispose)
        migrate(self.engine)

        self.service = SessionService(self.engine)

    def guest(self):
        return self.service.create_guest()["access_token"]

    def test_migration_tables(self):
        tables = inspect(self.engine).get_table_names()

        for name in (
            "guest_sessions",
            "incident_ownership",
            "detection_ownership",
        ):
            self.assertIn(name, tables)

    def test_repeatable_migration(self):
        self.assertEqual(migrate(self.engine), [])

    def test_guest_session(self):
        principal = self.service.resolve(self.guest())
        self.assertEqual(principal.kind, "guest")

    def test_distinct_guest_identities(self):
        first = self.service.resolve(self.guest())
        second = self.service.resolve(self.guest())

        self.assertNotEqual(
            first.owner_key, second.owner_key
        )

    def test_guest_revocation(self):
        token = self.guest()
        self.service.revoke_guest(token)

        with self.assertRaises(AuthError):
            self.service.resolve(token)

    def test_guest_expiration(self):
        token = self.guest()
        principal = self.service.resolve(token)

        with transaction(self.engine) as session:
            guest = session.get(
                GuestSession, principal.identifier
            )
            guest.expires_at = int(time.time()) - 1

        with self.assertRaises(AuthError):
            self.service.resolve(token)

    def test_token_digest_storage(self):
        token = self.guest()
        principal = self.service.resolve(token)

        with transaction(self.engine, write=False) as session:
            guest = session.get(
                GuestSession, principal.identifier
            )

            self.assertEqual(
                guest.token_hash, token_digest(token)
            )
            self.assertNotEqual(guest.token_hash, token)

    def test_invalid_token(self):
        with self.assertRaises(AuthError):
            self.service.resolve("invalid-token")

    def test_unowned_incident_denied(self):
        principal = self.service.resolve(self.guest())

        with transaction(self.engine, write=False) as session:
            with self.assertRaises(RepositoryError):
                require_incident_owner(
                    session, 999999, principal
                )

    def test_unowned_detection_denied(self):
        principal = self.service.resolve(self.guest())

        with transaction(self.engine, write=False) as session:
            with self.assertRaises(RepositoryError):
                require_detection_owner(
                    session, "missing-result", principal
                )

    def test_registered_identity(self):
        auth = AuthService(self.engine)

        account = auth.register({
            "email": "owner@example.test",
            "display_name": "Synthetic Owner",
            "password": "Synthetic-Password-2026!",
        })

        token = auth.login({
            "email": "owner@example.test",
            "password": "Synthetic-Password-2026!",
        })["access_token"]

        principal = self.service.resolve(token)

        self.assertEqual(principal.kind, "user")
        self.assertEqual(
            principal.identifier, account["id"]
        )

    def test_guest_and_user_namespaces(self):
        from backend.ownership_service import Principal

        self.assertNotEqual(
            Principal("guest", "example").owner_key,
            Principal("user", "example").owner_key,
        )


if __name__ == "__main__":
    unittest.main()