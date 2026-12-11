"""Registration, authentication and session revocation."""

import time
import uuid

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from backend.database import engine, transaction
from backend.auth_models import UserAccount, AuthSession
from backend.auth_contracts import RegisterRequest, LoginRequest
from backend.auth_security import (
    hash_password,
    verify_password,
    generate_session_token,
    token_digest,
    SESSION_SECONDS,
)


class AuthError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


# Prevent a missing account from skipping password verification.
DUMMY_HASH = hash_password(
    "nonexistent-account-" + uuid.uuid4().hex
)


def public_account(account):
    return {
        "id": account.id,
        "email": account.email,
        "display_name": account.display_name,
        "created_at": account.created_at,
    }


class AuthService:
    def __init__(self, db_engine=engine):
        self.db_engine = db_engine

    def register(self, payload):
        data = RegisterRequest.model_validate(payload)
        password_hash = hash_password(data.password)

        try:
            with transaction(self.db_engine) as db:
                account = UserAccount(
                    id=str(uuid.uuid4()),
                    email=data.email,
                    display_name=data.display_name,
                    password_hash=password_hash,
                    active=True,
                    created_at=int(time.time()),
                )

                db.add(account)
                db.flush()

                return public_account(account)

        except IntegrityError:
            raise AuthError("registration_unavailable") from None

    def login(self, payload):
        data = LoginRequest.model_validate(payload)

        with transaction(self.db_engine, write=False) as db:
            account = db.scalar(
                select(UserAccount).where(
                    UserAccount.email == data.email
                )
            )

            account_id = account.id if account else None

            stored_hash = (
                account.password_hash
                if account else DUMMY_HASH
            )

        valid = verify_password(data.password, stored_hash)

        if not valid or account_id is None:
            raise AuthError("invalid_credentials")

        with transaction(self.db_engine) as db:
            account = db.get(UserAccount, account_id)

            if (
                account is None
                or not account.active
                or account.password_hash != stored_hash
            ):
                raise AuthError("invalid_credentials")

            now = int(time.time())
            token = generate_session_token()

            session = AuthSession(
                token_hash=token_digest(token),
                user_id=account.id,
                created_at=now,
                expires_at=now + SESSION_SECONDS,
            )

            db.add(session)
            db.flush()

            return {
                "access_token": token,
                "token_type": "bearer",
                "expires_at": session.expires_at,
                "user": public_account(account),
            }

    def authenticate(self, token):
        try:
            digest = token_digest(token)
        except ValueError:
            raise AuthError("invalid_session") from None

        with transaction(self.db_engine, write=False) as db:
            session = db.get(AuthSession, digest)

            if (
                session is None
                or session.revoked_at is not None
                or session.expires_at <= int(time.time())
            ):
                raise AuthError("invalid_session")

            account = db.get(UserAccount, session.user_id)

            if account is None or not account.active:
                raise AuthError("invalid_session")

            return public_account(account)

    def logout(self, token):
        try:
            digest = token_digest(token)
        except ValueError:
            raise AuthError("invalid_session") from None

        with transaction(self.db_engine) as db:
            session = db.get(AuthSession, digest)

            if session is not None and session.revoked_at is None:
                session.revoked_at = int(time.time())

            return {"success": True}