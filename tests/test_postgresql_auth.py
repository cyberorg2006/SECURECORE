import os
import re
import time
import unittest
import uuid
from datetime import datetime, timedelta, timezone

import pyotp
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import OperationalError
from werkzeug.test import TestResponse
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-only-secret")
TEST_MFA_ENCRYPTION_KEY = Fernet.generate_key().decode("ascii")
os.environ["MFA_ENCRYPTION_KEY"] = TEST_MFA_ENCRYPTION_KEY

from app import create_app
from app.extensions import db
from app.mfa_crypto import encrypt_mfa_secret, fingerprint_mfa_secret
from app.models import LoginAttempt, User, UserLoginSession
from config import Config
from scripts.migrate_mfa_secrets import (
    _prepare_migration,
    migrate_existing_mfa_secrets,
)

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL", "").strip()


def _database_url(value: str, variable_name: str) -> URL:
    try:
        url = make_url(value)
    except Exception:
        raise RuntimeError(
            f"{variable_name} must be a valid PostgreSQL connection URL."
        ) from None

    if url.get_backend_name() != "postgresql":
        raise RuntimeError(f"{variable_name} must target PostgreSQL.")

    if not url.host or not url.database:
        raise RuntimeError(
            f"{variable_name} must include a PostgreSQL host and database name."
        )

    return url.set(drivername="postgresql+psycopg")


def _database_target(url: URL) -> tuple[str, int, str]:
    if not url.host or not url.database:
        raise RuntimeError(
            "PostgreSQL database targets must include a host and database name."
        )

    return (
        url.host.casefold(),
        url.port or 5432,
        url.database,
    )


def _ensure_isolated_test_target(
    test_url: URL,
    production_url_value: str,
) -> None:
    if production_url_value:
        try:
            production_url = make_url(production_url_value)
        except Exception:
            raise RuntimeError(
                "Cannot verify TEST_DATABASE_URL is separate from "
                "DATABASE_URL because DATABASE_URL is invalid."
            ) from None

        if production_url.get_backend_name() == "postgresql":
            if not production_url.host or not production_url.database:
                raise RuntimeError(
                    "Cannot verify TEST_DATABASE_URL is separate from "
                    "DATABASE_URL because DATABASE_URL lacks a host or database."
                )

            if _database_target(test_url) == _database_target(production_url):
                raise RuntimeError(
                    "Refusing to run PostgreSQL integration tests against "
                    "the DATABASE_URL database target."
                )
    elif "test" not in test_url.database.casefold():
        raise RuntimeError(
            "When DATABASE_URL is unset, the TEST_DATABASE_URL database "
            "name must contain 'test'."
        )


class PostgreSQLDatabaseSafetyTests(unittest.TestCase):
    def test_production_database_target_is_refused(self) -> None:
        test_url = _database_url(
            "postgresql+psycopg://test-user@db.example/securecore",
            "TEST_DATABASE_URL",
        )

        with self.assertRaisesRegex(RuntimeError, "Refusing to run"):
            _ensure_isolated_test_target(
                test_url,
                "postgresql+psycopg://prod-user@db.example/securecore",
            )

    def test_dedicated_database_target_is_allowed(self) -> None:
        test_url = _database_url(
            "postgresql+psycopg://test-user@db.example/securecore_test",
            "TEST_DATABASE_URL",
        )

        _ensure_isolated_test_target(
            test_url,
            "postgresql+psycopg://prod-user@db.example/securecore",
        )

    def test_database_name_must_identify_test_database_without_production_url(
        self,
    ) -> None:
        test_url = _database_url(
            "postgresql+psycopg://test-user@db.example/securecore",
            "TEST_DATABASE_URL",
        )

        with self.assertRaisesRegex(RuntimeError, "name must contain 'test'"):
            _ensure_isolated_test_target(test_url, "")


@unittest.skipUnless(
    TEST_DATABASE_URL,
    "Set TEST_DATABASE_URL to a dedicated PostgreSQL test database; "
    "these tests never fall back to DATABASE_URL.",
)
class PostgreSQLAuthenticationIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._app = None
        cls._admin_engine = None
        cls._limiter_test_counter = 0
        cls._schema = f"securecore_test_{uuid.uuid4().hex}"

        test_url = _database_url(TEST_DATABASE_URL, "TEST_DATABASE_URL")
        _ensure_isolated_test_target(
            test_url,
            Config.DATABASE_URL.strip(),
        )

        cls._admin_engine = create_engine(
            test_url,
            pool_pre_ping=True,
            hide_parameters=True,
        )

        try:
            with cls._admin_engine.begin() as connection:
                connection.exec_driver_sql(
                    f'CREATE SCHEMA "{cls._schema}"'
                )

            cls._app = create_app(
                {
                    "SECRET_KEY": "test-only-secret",
                    "APP_ENV": "development",
                    "SQLALCHEMY_DATABASE_URI": test_url.render_as_string(
                        hide_password=False
                    ),
                    "SQLALCHEMY_ENGINE_OPTIONS": {
                        "pool_pre_ping": True,
                        "hide_parameters": True,
                    },
                    "AUTO_CREATE_DB_SCHEMA": False,
                    "DEMO_ADMIN_ENABLED": False,
                    "MFA_ENCRYPTION_KEY": TEST_MFA_ENCRYPTION_KEY,
                    "RATELIMIT_STORAGE_URI": "memory://",
                    "TESTING": True,
                }
            )

            with cls._app.app_context():

                def set_test_schema(connection, connection_record) -> None:
                    cursor = connection.cursor()
                    try:
                        cursor.execute(
                            f'SET search_path TO "{cls._schema}"'
                        )
                        connection.commit()
                    finally:
                        cursor.close()

                event.listen(
                    db.engine,
                    "connect",
                    set_test_schema,
                )

                db.engine.dispose()
                db.create_all()
        except Exception as setup_error:
            try:
                cls._cleanup_schema()
            except Exception as cleanup_error:
                raise RuntimeError(
                    "PostgreSQL integration setup failed "
                    f"({type(setup_error).__name__}); cleanup also failed "
                    f"({type(cleanup_error).__name__})."
                ) from None

            raise RuntimeError(
                "PostgreSQL integration setup failed "
                f"({type(setup_error).__name__}); verify TEST_DATABASE_URL "
                "connectivity and CREATE/DROP SCHEMA privileges."
            ) from None

    @classmethod
    def _cleanup_schema(cls) -> None:
        if cls._app is not None:
            with cls._app.app_context():
                db.session.remove()
                db.engine.dispose()

        if cls._admin_engine is not None:
            with cls._admin_engine.begin() as connection:
                connection.exec_driver_sql(
                    f'DROP SCHEMA IF EXISTS "{cls._schema}" CASCADE'
                )
            cls._admin_engine.dispose()

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            cls._cleanup_schema()
        except Exception as cleanup_error:
            raise RuntimeError(
                "Could not remove the isolated PostgreSQL test schema "
                f"({type(cleanup_error).__name__})."
            ) from None
        finally:
            super().tearDownClass()

    def setUp(self) -> None:
        self.app = self._app
        self.client = self.app.test_client()
        type(self)._limiter_test_counter += 1
        counter = type(self)._limiter_test_counter
        self.client.environ_base["REMOTE_ADDR"] = (
            f"198.51.{100 + (counter // 254)}.{(counter % 254) + 1}"
        )
        with self.app.app_context():
            db.session.remove()
            db.drop_all()
            db.create_all()

    def tearDown(self) -> None:
        with self.app.app_context():
            db.session.remove()
            db.drop_all()

    def test_mfa_migration_lock_blocks_concurrent_secret_update(self) -> None:
        secret = pyotp.random_base32()
        with self.app.app_context():
            user = User(
                username="mfa-migration-lock",
                email="mfa-migration-lock@example.com",
                password_hash="test-only",
                mfa_secret=secret,
            )
            db.session.add(user)
            db.session.commit()
            user_id = user.id

            connection = db.engine.connect()
            transaction = connection.begin()
            try:
                def prepare_with_competing_update(
                    migration_connection,
                    encryption_key,
                ):
                    with self.assertRaises(OperationalError):
                        with db.engine.begin() as competing_connection:
                            competing_connection.exec_driver_sql(
                                "SET LOCAL lock_timeout = '100ms'"
                            )
                            competing_connection.execute(
                                text(
                                    "UPDATE users SET mfa_secret = :secret "
                                    "WHERE id = :user_id"
                                ),
                                {
                                    "secret": "CONCURRENT_SECRET",
                                    "user_id": user_id,
                                },
                            )
                    return _prepare_migration(
                        migration_connection,
                        encryption_key,
                    )

                with patch(
                    "scripts.migrate_mfa_secrets._prepare_migration",
                    side_effect=prepare_with_competing_update,
                ):
                    migrate_existing_mfa_secrets(
                        connection,
                        TEST_MFA_ENCRYPTION_KEY,
                    )
            finally:
                transaction.rollback()
                connection.close()
                db.session.remove()

    def csrf_token(self, path: str) -> str:
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200)
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode()

    def register(
        self,
        username: str = "pguser",
        email: str = "pguser@example.com",
    ) -> TestResponse:
        return self.client.post(
            "/register",
            data={
                "csrf_token": self.csrf_token("/register"),
                "username": username,
                "email": email,
                "password": "Test-Secure-Password-123",
                "password_confirmation": "Test-Secure-Password-123",
            },
        )

    def sign_in(
        self,
        email: str = "pguser@example.com",
        password: str = "Test-Secure-Password-123",
    ) -> TestResponse:
        return self.client.post(
            "/login",
            data={
                "csrf_token": self.csrf_token("/login"),
                "email": email,
                "password": password,
            },
        )

    def test_registration_persists_active_argon2id_user(self) -> None:
        response = self.register(
            username="PGUser",
            email="PGUser@example.com",
        )
        self.assertEqual(response.status_code, 302)

        with self.app.app_context():
            user = User.query.one()
            self.assertEqual(user.username, "pguser")
            self.assertEqual(user.email, "pguser@example.com")
            self.assertTrue(user.is_active)
            self.assertTrue(user.password_hash.startswith("$argon2id$"))
            self.assertTrue(user.check_password("Test-Secure-Password-123"))

    def test_login_succeeds_and_creates_server_side_session(self) -> None:
        self.assertEqual(self.register().status_code, 302)

        response = self.sign_in()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/dashboard"))
        self.assertEqual(self.client.get("/dashboard").status_code, 200)

        with self.app.app_context():
            self.assertEqual(UserLoginSession.query.count(), 1)

    def test_failed_attempts_increment_and_success_resets_them(self) -> None:
        self.assertEqual(self.register().status_code, 302)

        for expected_attempts in (1, 2):
            response = self.sign_in(password="Incorrect-Password-123")
            self.assertEqual(response.status_code, 401)
            with self.app.app_context():
                user = User.query.one()
                self.assertEqual(user.failed_login_attempts, expected_attempts)
                self.assertIsNone(user.locked_until)

        self.assertEqual(self.sign_in().status_code, 302)
        with self.app.app_context():
            self.assertEqual(User.query.one().failed_login_attempts, 0)
            self.assertEqual(LoginAttempt.query.count(), 3)

    def test_three_failed_attempts_apply_five_minute_lockout(self) -> None:
        self.assertEqual(self.register().status_code, 302)

        for _ in range(3):
            response = self.sign_in(password="Incorrect-Password-123")
            self.assertEqual(response.status_code, 401)

        with self.app.app_context():
            user = User.query.one()
            self.assertEqual(user.failed_login_attempts, 3)
            self.assertIsNotNone(user.locked_until)
            locked_until = user.locked_until
            if locked_until.tzinfo is None:
                locked_until = locked_until.replace(tzinfo=timezone.utc)
            seconds_remaining = (
                locked_until - datetime.now(timezone.utc)
            ).total_seconds()
            self.assertGreater(seconds_remaining, 295)
            self.assertLessEqual(seconds_remaining, 300)

        blocked = self.sign_in()
        self.assertEqual(blocked.status_code, 401)
        self.assertIn(b"temporarily locked", blocked.data)

    def test_admin_can_unlock_a_locked_account(self) -> None:
        admin = User(
            username="pgadmin",
            email="pgadmin@example.com",
            is_admin=True,
        )
        admin.set_password("Test-Admin-Password-123")
        locked_user = User(
            username="lockedpguser",
            email="lockedpguser@example.com",
            failed_login_attempts=3,
            locked_until=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
        locked_user.set_password("Test-Locked-Account-Password-123")

        with self.app.app_context():
            db.session.add_all((admin, locked_user))
            db.session.commit()
            locked_user_id = locked_user.id

        login = self.client.post(
            "/login",
            data={
                "csrf_token": self.csrf_token("/admin/login"),
                "login_context": "admin",
                "username": "pgadmin",
                "password": "Test-Admin-Password-123",
            },
        )
        self.assertEqual(login.status_code, 302)
        self.assertTrue(login.headers["Location"].endswith("/admin/terminal"))
        self.assertEqual(self.client.get("/admin/terminal").status_code, 200)

        unlocked = self.client.post(
            f"/admin/users/{locked_user_id}/unlock",
            data={"csrf_token": self.csrf_token("/admin/terminal")},
        )
        self.assertEqual(unlocked.status_code, 302)

        with self.app.app_context():
            user = db.session.get(User, locked_user_id)
            self.assertEqual(user.failed_login_attempts, 0)
            self.assertIsNone(user.locked_until)

    def test_mfa_login_verification_uses_postgresql_state(self) -> None:
        self.assertEqual(self.register().status_code, 302)
        secret = pyotp.random_base32()

        with self.app.app_context():
            user = User.query.one()
            user.mfa_enabled = True
            encryption_key = self.app.config["MFA_ENCRYPTION_KEY"]
            user.mfa_secret = encrypt_mfa_secret(secret, encryption_key)
            user.mfa_secret_fingerprint = fingerprint_mfa_secret(
                secret,
                encryption_key,
            )
            db.session.commit()

        challenge = self.sign_in()
        self.assertEqual(challenge.status_code, 302)
        self.assertTrue(challenge.headers["Location"].endswith("/mfa/verify"))

        verification_token = self.csrf_token("/mfa/verify")
        totp = pyotp.TOTP(secret)
        until_next_code = totp.interval - (time.time() % totp.interval)
        if until_next_code < 2:
            time.sleep(until_next_code + 0.1)
        code = totp.now()

        verified = self.client.post(
            "/mfa/verify",
            data={"csrf_token": verification_token, "otp": code},
        )
        self.assertEqual(verified.status_code, 302)
        self.assertTrue(verified.headers["Location"].endswith("/dashboard"))
        self.assertEqual(self.client.get("/dashboard").status_code, 200)

        with self.app.app_context():
            user = User.query.one()
            self.assertIsNotNone(user.mfa_last_counter)
            self.assertEqual(UserLoginSession.query.count(), 1)

    def test_logout_revokes_server_side_session(self) -> None:
        self.assertEqual(self.register().status_code, 302)
        self.assertEqual(self.sign_in().status_code, 302)
        session_cookie = self.client.get_cookie("session")
        self.assertIsNotNone(session_cookie)

        self.assertEqual(self.client.get("/dashboard").status_code, 200)
        logout = self.client.post(
            "/logout",
            data={"csrf_token": self.csrf_token("/")},
        )
        self.assertEqual(logout.status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

        copied_client = self.app.test_client()
        copied_client.set_cookie("session", session_cookie.value)
        self.assertEqual(copied_client.get("/dashboard").status_code, 302)
        with self.app.app_context():
            self.assertEqual(UserLoginSession.query.count(), 0)
