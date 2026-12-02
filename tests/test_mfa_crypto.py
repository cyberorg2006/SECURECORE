import os
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

import pyotp
from cryptography.fernet import Fernet
from sqlalchemy import (
    Column,
    event,
    Integer,
    MetaData,
    String,
    Table,
    create_engine,
    inspect,
    select,
    text,
)
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import IntegrityError, OperationalError

from app.mfa_crypto import (
    LegacyMFASecretError,
    MFAEncryptionConfigurationError,
    MFASecretDecryptionError,
    decrypt_mfa_secret,
    encrypt_mfa_secret,
    fingerprint_mfa_secret,
    validate_mfa_encryption_key,
)
from scripts.migrate_mfa_secrets import (
    MFASecretMigrationError,
    MigrationPlan,
    _prepare_migration,
    main as migration_main,
    migrate_existing_mfa_secrets,
)
from scripts.migrate_sqlite_to_supabase import (
    MFASecretPreflightError,
    validate_source_mfa_secrets,
)


class MFASecretEncryptionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = Fernet.generate_key().decode("ascii")
        self.secret = pyotp.random_base32()

    def test_encryption_round_trips_and_fingerprint_is_keyed(self) -> None:
        encrypted = encrypt_mfa_secret(self.secret, self.key)

        self.assertNotEqual(encrypted, self.secret)
        self.assertTrue(encrypted.startswith("fernet:v1:"))
        self.assertEqual(decrypt_mfa_secret(encrypted, self.key), self.secret)
        self.assertEqual(
            fingerprint_mfa_secret(self.secret, self.key),
            fingerprint_mfa_secret(self.secret, self.key),
        )
        self.assertNotEqual(
            fingerprint_mfa_secret(self.secret, self.key),
            fingerprint_mfa_secret(self.secret, Fernet.generate_key().decode()),
        )

    def test_invalid_key_is_rejected(self) -> None:
        with self.assertRaises(MFAEncryptionConfigurationError):
            validate_mfa_encryption_key("invalid")

    def test_wrong_key_and_legacy_plaintext_fail_closed(self) -> None:
        encrypted = encrypt_mfa_secret(self.secret, self.key)

        with self.assertRaises(MFASecretDecryptionError):
            decrypt_mfa_secret(encrypted, Fernet.generate_key().decode())
        with self.assertRaises(LegacyMFASecretError):
            decrypt_mfa_secret(self.secret, self.key)


class MFASafeMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = create_engine("sqlite://")
        self.key = Fernet.generate_key().decode("ascii")
        self.secret = pyotp.random_base32()
        with self.engine.begin() as connection:
            connection.exec_driver_sql(
                "CREATE TABLE users ("
                "id INTEGER PRIMARY KEY, "
                "mfa_secret VARCHAR(32)"
                ")"
            )
            connection.exec_driver_sql(
                "CREATE UNIQUE INDEX uq_users_mfa_secret ON users (mfa_secret)"
            )
            connection.execute(
                text(
                    "INSERT INTO users (id, mfa_secret) "
                    "VALUES (1, :secret), (2, NULL)"
                ),
                {"secret": self.secret},
            )

    def tearDown(self) -> None:
        self.engine.dispose()

    def test_migration_preserves_secrets_and_is_idempotent(self) -> None:
        with self.engine.begin() as connection:
            summary = migrate_existing_mfa_secrets(connection, self.key)

        self.assertEqual(summary.secrets_found, 1)
        self.assertEqual(summary.secrets_updated, 1)
        self.assertTrue(summary.fingerprint_column_added)

        with self.engine.connect() as connection:
            row = connection.execute(
                text(
                    "SELECT mfa_secret, mfa_secret_fingerprint "
                    "FROM users WHERE id = 1"
                )
            ).one()
            self.assertNotEqual(row.mfa_secret, self.secret)
            self.assertEqual(
                decrypt_mfa_secret(row.mfa_secret, self.key),
                self.secret,
            )
            self.assertEqual(
                row.mfa_secret_fingerprint,
                fingerprint_mfa_secret(self.secret, self.key),
            )
            self.assertEqual(
                connection.execute(
                    text("SELECT COUNT(*) FROM users")
                ).scalar_one(),
                2,
            )
            indexes = {
                index["name"] for index in inspect(connection).get_indexes("users")
            }
            self.assertIn("uq_users_mfa_secret_fingerprint", indexes)

        with self.engine.begin() as connection:
            repeated = migrate_existing_mfa_secrets(connection, self.key)
        self.assertEqual(repeated.secrets_found, 1)
        self.assertEqual(repeated.secrets_updated, 0)

    def test_unknown_ciphertext_version_aborts_without_schema_change(self) -> None:
        with self.engine.begin() as connection:
            connection.execute(
                text("UPDATE users SET mfa_secret = :secret WHERE id = 1"),
                {"secret": "fernet:v2:unsupported"},
            )

        with self.assertRaises(MFASecretMigrationError):
            with self.engine.begin() as connection:
                migrate_existing_mfa_secrets(connection, self.key)

        with self.engine.connect() as connection:
            columns = {
                column["name"]
                for column in inspect(connection).get_columns("users")
            }
            self.assertNotIn("mfa_secret_fingerprint", columns)
            self.assertEqual(
                connection.execute(
                    text("SELECT mfa_secret FROM users WHERE id = 1")
                ).scalar_one(),
                "fernet:v2:unsupported",
            )

    def test_failed_migration_rolls_back_schema_and_secret_updates(self) -> None:
        with self.engine.begin() as connection:
            connection.exec_driver_sql(
                "CREATE TRIGGER reject_mfa_update "
                "BEFORE UPDATE ON users "
                "WHEN OLD.id = 1 "
                "BEGIN SELECT RAISE(ABORT, 'isolated test failure'); END"
            )

        with self.assertRaises(IntegrityError):
            with self.engine.begin() as connection:
                migrate_existing_mfa_secrets(connection, self.key)

        with self.engine.connect() as connection:
            columns = {
                column["name"]
                for column in inspect(connection).get_columns("users")
            }
            self.assertNotIn("mfa_secret_fingerprint", columns)
            self.assertEqual(
                connection.execute(
                    text("SELECT mfa_secret FROM users WHERE id = 1")
                ).scalar_one(),
                self.secret,
            )

    def test_sqlite_write_reservation_precedes_preparation_and_blocks_writes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            database_path = Path(temp_dir) / "migration-lock.sqlite"
            migration_engine = create_engine(
                URL.create("sqlite", database=str(database_path)),
            )
            competing_engine = create_engine(
                URL.create("sqlite", database=str(database_path)),
                connect_args={"timeout": 0},
            )
            try:
                with migration_engine.begin() as connection:
                    connection.exec_driver_sql(
                        "CREATE TABLE users ("
                        "id INTEGER PRIMARY KEY, "
                        "mfa_secret VARCHAR(32)"
                        ")"
                    )
                    connection.execute(
                        text(
                            "INSERT INTO users (id, mfa_secret) "
                            "VALUES (1, :secret)"
                        ),
                        {"secret": self.secret},
                    )

                events = []

                def record_statement(
                    connection,
                    cursor,
                    statement,
                    parameters,
                    context,
                    executemany,
                ) -> None:
                    events.append(("sql", statement.strip().upper()))

                event.listen(
                    migration_engine,
                    "before_cursor_execute",
                    record_statement,
                )
                original_prepare = _prepare_migration

                def prepare_with_competing_write(
                    connection,
                    encryption_key,
                ):
                    events.append(("prepare", None))
                    with self.assertRaises(OperationalError):
                        with competing_engine.begin() as competing_connection:
                            competing_connection.execute(
                                text(
                                    "UPDATE users SET mfa_secret = :secret "
                                    "WHERE id = 1"
                                ),
                                {"secret": "CONCURRENT_SECRET"},
                            )
                    return original_prepare(connection, encryption_key)

                with migration_engine.begin() as connection:
                    with patch(
                        "scripts.migrate_mfa_secrets._prepare_migration",
                        side_effect=prepare_with_competing_write,
                    ):
                        migrate_existing_mfa_secrets(connection, self.key)

                lock_event = ("sql", "BEGIN IMMEDIATE")
                self.assertLess(events.index(lock_event), events.index(("prepare", None)))
                with competing_engine.connect() as connection:
                    stored_secret = connection.execute(
                        text("SELECT mfa_secret FROM users WHERE id = 1")
                    ).scalar_one()
                self.assertNotEqual(stored_secret, "CONCURRENT_SECRET")
            finally:
                migration_engine.dispose()
                competing_engine.dispose()

    def test_postgresql_table_lock_precedes_preparation(self) -> None:
        events = []
        connection = Mock()
        connection.dialect.name = "postgresql"
        connection.exec_driver_sql.side_effect = lambda statement: (
            events.append(("sql", statement))
        )
        inspector = Mock()
        inspector.has_table.side_effect = lambda name: (
            events.append(("has_table", name)) or True
        )
        plan = MigrationPlan(0, (), False, False)

        def prepare(connection, encryption_key):
            events.append(("prepare", None))
            return plan

        with patch(
            "scripts.migrate_mfa_secrets.inspect",
            return_value=inspector,
        ), patch(
            "scripts.migrate_mfa_secrets._prepare_migration",
            side_effect=prepare,
        ):
            migrate_existing_mfa_secrets(connection, self.key)

        self.assertEqual(
            events,
            [
                ("has_table", "users"),
                ("sql", "LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE"),
                ("prepare", None),
                (
                    "sql",
                    "CREATE UNIQUE INDEX IF NOT EXISTS "
                    "uq_users_mfa_secret_fingerprint "
                    "ON users (mfa_secret_fingerprint)",
                ),
            ],
        )

    def test_postgresql_missing_users_table_is_not_locked(self) -> None:
        connection = Mock()
        connection.dialect.name = "postgresql"
        inspector = Mock()
        inspector.has_table.return_value = False

        with patch(
            "scripts.migrate_mfa_secrets.inspect",
            return_value=inspector,
        ), patch(
            "scripts.migrate_mfa_secrets._prepare_migration"
        ) as prepare:
            with self.assertRaisesRegex(
                MFASecretMigrationError,
                "does not contain a users table",
            ):
                migrate_existing_mfa_secrets(connection, self.key)

        connection.exec_driver_sql.assert_not_called()
        prepare.assert_not_called()


class SQLiteToPostgreSQLMFASecretPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source_engine = create_engine("sqlite://")
        self.destination_engine = create_engine("sqlite://")
        self.key = Fernet.generate_key().decode("ascii")
        self.secret = pyotp.random_base32()

        source_metadata = MetaData()
        self.users = Table(
            "users",
            source_metadata,
            Column("id", Integer, primary_key=True),
            Column("mfa_secret", String(255), nullable=True),
        )
        source_metadata.create_all(self.source_engine)
        with self.source_engine.begin() as connection:
            connection.execute(
                self.users.insert(),
                [
                    {
                        "id": 1,
                        "mfa_secret": encrypt_mfa_secret(self.secret, self.key),
                    },
                    {"id": 2, "mfa_secret": None},
                ],
            )

        destination_metadata = MetaData()
        self.destination_marker = Table(
            "existing_marker",
            destination_metadata,
            Column("id", Integer, primary_key=True),
            Column("value", String(32), nullable=False),
        )
        destination_metadata.create_all(self.destination_engine)
        with self.destination_engine.begin() as connection:
            connection.execute(
                self.destination_marker.insert(),
                {"id": 1, "value": "unchanged"},
            )

    def tearDown(self) -> None:
        self.source_engine.dispose()
        self.destination_engine.dispose()

    def _assert_destination_unchanged(self) -> None:
        with self.destination_engine.connect() as connection:
            marker = connection.execute(
                select(self.destination_marker.c.value)
            ).scalar_one()
            self.assertEqual(marker, "unchanged")

    def test_supported_encrypted_and_null_secrets_pass_preflight(self) -> None:
        with self.source_engine.connect() as connection:
            validate_source_mfa_secrets(connection, self.users, self.key)

        self._assert_destination_unchanged()

    def test_plaintext_malformed_and_unsupported_secrets_abort_preflight(self) -> None:
        invalid_secrets = (
            self.secret,
            "fernet:v1:not-a-valid-token",
            "fernet:v2:unsupported-version",
        )
        for invalid_secret in invalid_secrets:
            with self.subTest(secret_kind=invalid_secret.split(":")[0]):
                with self.source_engine.begin() as connection:
                    connection.execute(
                        self.users.update()
                        .where(self.users.c.id == 1)
                        .values(mfa_secret=invalid_secret)
                    )

                with self.source_engine.connect() as connection:
                    with self.assertRaises(MFASecretPreflightError) as error:
                        validate_source_mfa_secrets(
                            connection,
                            self.users,
                            self.key,
                        )

                self.assertNotIn(invalid_secret, str(error.exception))
                self._assert_destination_unchanged()


class MFAMigrationCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "isolated.sqlite"
        self.key = Fernet.generate_key().decode("ascii")
        self.secret = pyotp.random_base32()
        connection = sqlite3.connect(self.database_path)
        try:
            connection.execute(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, mfa_secret VARCHAR(32))"
            )
            connection.execute(
                "INSERT INTO users (id, mfa_secret) VALUES (1, ?)",
                (self.secret,),
            )
            connection.commit()
        finally:
            connection.close()

        self.database_url = URL.create(
            "sqlite",
            database=str(self.database_path),
        ).render_as_string()
        self.database_name = make_url(self.database_url).database

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def _invoke(self, arguments: list[str], configured_url: str):
        environment = {
            "MFA_MIGRATION_DATABASE_URL": self.database_url,
            "MFA_ENCRYPTION_KEY": self.key,
            "DATABASE_URL": configured_url,
        }
        with patch.dict(os.environ, environment):
            output = StringIO()
            with redirect_stdout(output):
                result = migration_main(arguments)
        return result, output.getvalue()

    def _stored_secret(self) -> str:
        connection = sqlite3.connect(self.database_path)
        try:
            return connection.execute(
                "SELECT mfa_secret FROM users WHERE id = 1"
            ).fetchone()[0]
        finally:
            connection.close()

    def test_cli_dry_run_confirmation_apply_and_rerun(self) -> None:
        status, output = self._invoke([], "sqlite:///different-configured.db")
        self.assertEqual(status, 0)
        self.assertEqual(self._stored_secret(), self.secret)
        self.assertNotIn(self.secret, output)
        self.assertNotIn(self.key, output)

        with self.assertRaisesRegex(RuntimeError, "--confirm-database"):
            self._invoke(
                ["--apply", "--confirm-database", "wrong-database"],
                "sqlite:///different-configured.db",
            )
        self.assertEqual(self._stored_secret(), self.secret)

        arguments = [
            "--apply",
            "--confirm-database",
            self.database_name,
        ]
        status, output = self._invoke(
            arguments,
            "sqlite:///different-configured.db",
        )
        self.assertEqual(status, 0)
        self.assertNotIn(self.secret, output)
        self.assertNotIn(self.key, output)
        encrypted = self._stored_secret()
        self.assertNotEqual(encrypted, self.secret)
        self.assertEqual(decrypt_mfa_secret(encrypted, self.key), self.secret)

        status, output = self._invoke(arguments, "sqlite:///different-configured.db")
        self.assertEqual(status, 0)
        self.assertIn("0 MFA secrets encrypted or repaired", output)

    def test_cli_refuses_configured_database_without_explicit_override(self) -> None:
        with patch("scripts.migrate_mfa_secrets.create_engine") as create_engine:
            with self.assertRaisesRegex(RuntimeError, "matches DATABASE_URL"):
                self._invoke([], self.database_url)
            create_engine.assert_not_called()
        self.assertEqual(self._stored_secret(), self.secret)


if __name__ == "__main__":
    unittest.main()
