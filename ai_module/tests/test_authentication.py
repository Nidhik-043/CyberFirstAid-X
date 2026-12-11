import tempfile
import time
import unittest
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy import inspect, select

from backend.database import build_engine, transaction
from backend.migrations import migrate
from backend.auth_models import UserAccount, AuthSession
from backend.auth_service import AuthService, AuthError
from backend.auth_security import (
    hash_password,
    verify_password,
    token_digest,
    generate_session_token,
)


PASSWORD = "Synthetic-Test-Password-2026!"


class PasswordTests(unittest.TestCase):

    def test_password_hash_not_plaintext(self):
        self.assertNotEqual(hash_password(PASSWORD), PASSWORD)

    def test_correct_password(self):
        self.assertTrue(
            verify_password(PASSWORD, hash_password(PASSWORD))
        )

    def test_wrong_password(self):
        self.assertFalse(
            verify_password(
                "Incorrect-password",
                hash_password(PASSWORD),
            )
        )

    def test_unique_salts(self):
        self.assertNotEqual(
            hash_password(PASSWORD),
            hash_password(PASSWORD),
        )

    def test_short_password_rejected(self):
        with self.assertRaises(ValueError):
            hash_password("short")

    def test_invalid_hash_rejected(self):
        self.assertFalse(
            verify_password(PASSWORD, "invalid")
        )

    def test_unique_tokens(self):
        self.assertNotEqual(
            generate_session_token(),
            generate_session_token(),
        )


class AuthenticationTests(unittest.TestCase):

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        path = Path(temporary.name) / "auth-test.db"

        self.engine = build_engine(
            "sqlite:///" + path.as_posix()
        )

        self.addCleanup(self.engine.dispose)

        migrate(self.engine)

        self.service = AuthService(self.engine)

        self.payload = {
            "email": "student@example.test",
            "display_name": "Test Student",
            "password": PASSWORD,
        }

    def register(self):
        return self.service.register(self.payload)

    def login(self):
        return self.service.login({
            "email": self.payload["email"],
            "password": PASSWORD,
        })

    def test_migration_v4_tables(self):
        tables = inspect(self.engine).get_table_names()

        self.assertIn("user_accounts", tables)
        self.assertIn("auth_sessions", tables)

    def test_repeatable_migration(self):
        self.assertEqual(migrate(self.engine), [])

    def test_registration(self):
        result = self.register()

        self.assertEqual(
            result["email"],
            self.payload["email"],
        )

    def test_password_not_returned(self):
        result = self.register()

        self.assertNotIn("password", result)
        self.assertNotIn("password_hash", result)

    def test_password_stored_as_hash(self):
        self.register()

        with transaction(self.engine, write=False) as db:
            account = db.scalar(select(UserAccount))

            self.assertNotEqual(
                account.password_hash, PASSWORD
            )

    def test_duplicate_registration(self):
        self.register()

        with self.assertRaises(AuthError):
            self.register()

    def test_case_insensitive_email(self):
        self.register()

        with self.assertRaises(AuthError):
            self.service.register({
                **self.payload,
                "email": "STUDENT@EXAMPLE.TEST",
            })

    def test_invalid_email(self):
        with self.assertRaises(ValidationError):
            self.service.register({
                **self.payload,
                "email": "invalid-email",
            })

    def test_admin_role_injection_rejected(self):
        with self.assertRaises(ValidationError):
            self.service.register({
                **self.payload,
                "role": "admin",
            })

    def test_login_success(self):
        self.register()
        result = self.login()

        self.assertIn("access_token", result)
        self.assertEqual(result["token_type"], "bearer")

    def test_wrong_password(self):
        self.register()

        with self.assertRaises(AuthError):
            self.service.login({
                "email": self.payload["email"],
                "password": "Wrong-password-2026",
            })

    def test_unknown_account(self):
        with self.assertRaises(AuthError):
            self.login()

    def test_current_account(self):
        account = self.register()
        token = self.login()["access_token"]

        result = self.service.authenticate(token)

        self.assertEqual(result["id"], account["id"])

    def test_raw_token_not_stored(self):
        self.register()
        token = self.login()["access_token"]

        with transaction(self.engine, write=False) as db:
            session = db.scalar(select(AuthSession))

            self.assertNotEqual(session.token_hash, token)
            self.assertEqual(
                session.token_hash,
                token_digest(token),
            )

    def test_invalid_token(self):
        with self.assertRaises(AuthError):
            self.service.authenticate(
                generate_session_token()
            )

    def test_logout_revokes_token(self):
        self.register()
        token = self.login()["access_token"]

        self.service.logout(token)

        with self.assertRaises(AuthError):
            self.service.authenticate(token)

    def test_expired_session(self):
        self.register()
        token = self.login()["access_token"]

        with transaction(self.engine) as db:
            session = db.get(
                AuthSession, token_digest(token)
            )

            session.expires_at = int(time.time()) - 1

        with self.assertRaises(AuthError):
            self.service.authenticate(token)

    def test_inactive_account(self):
        account = self.register()
        token = self.login()["access_token"]

        with transaction(self.engine) as db:
            db.get(UserAccount, account["id"]).active = False

        with self.assertRaises(AuthError):
            self.service.authenticate(token)

    def test_two_accounts_have_distinct_ids(self):
        first = self.register()

        second = self.service.register({
            **self.payload,
            "email": "second@example.test",
        })

        self.assertNotEqual(first["id"], second["id"])

    def test_logout_only_revokes_selected_session(self):
        self.register()

        first = self.login()["access_token"]
        second = self.login()["access_token"]

        self.service.logout(first)

        with self.assertRaises(AuthError):
            self.service.authenticate(first)

        self.assertEqual(
            self.service.authenticate(second)["email"],
            self.payload["email"],
        )


if __name__ == "__main__":
    unittest.main()