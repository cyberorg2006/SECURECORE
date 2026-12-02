import argparse
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from dotenv import dotenv_values
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError, SQLAlchemyError

from app.mfa_crypto import (
    MFA_SECRET_VERSION_PREFIX,
    MFAEncryptionError,
    decrypt_mfa_secret,
    encrypt_mfa_secret,
    fingerprint_mfa_secret,
    validate_mfa_encryption_key,
)


class MFASecretMigrationError(RuntimeError):
    pass


@dataclass(frozen=True)
class MigrationPlan:
    secrets_found: int
    updates: tuple[tuple[int, str, str, str], ...]
    add_fingerprint_column: bool
    widen_secret_column: bool


@dataclass(frozen=True)
class MigrationSummary:
    secrets_found: int
    secrets_updated: int
    fingerprint_column_added: bool
    secret_column_widened: bool


def _database_identity(url: URL) -> tuple[str, str, int | None, str]:
    return (
        url.get_backend_name(),
        (url.host or "").casefold(),
        url.port,
        url.database or "",
    )


def _configured_database_url() -> str:
    environment_url = os.getenv("DATABASE_URL", "").strip()
    if environment_url:
        return environment_url

    values = dotenv_values(Path(__file__).resolve().parents[1] / ".env")
    return str(values.get("DATABASE_URL") or "").strip()


def _prepare_migration(
    connection,
    encryption_key: str,
) -> MigrationPlan:
    if connection.dialect.name not in {"postgresql", "sqlite"}:
        raise MFASecretMigrationError(
            "MFA migration supports PostgreSQL and SQLite only."
        )

    inspector = inspect(connection)
    if not inspector.has_table("users"):
        raise MFASecretMigrationError(
            "The selected database does not contain a users table."
        )

    columns = inspector.get_columns("users")
    column_by_name = {column["name"]: column for column in columns}
    if "mfa_secret" not in column_by_name:
        raise MFASecretMigrationError(
            "The users table does not contain mfa_secret."
        )

    has_fingerprint = "mfa_secret_fingerprint" in column_by_name
    selected_columns = "id, mfa_secret"
    if has_fingerprint:
        selected_columns += ", mfa_secret_fingerprint"

    rows = connection.execute(
        text(f"SELECT {selected_columns} FROM users")
    ).mappings()

    updates: list[tuple[int, str, str, str]] = []
    seen_fingerprints: dict[str, int] = {}
    secrets_found = 0

    for row in rows:
        user_id = row["id"]
        stored_secret = row["mfa_secret"]
        stored_fingerprint = (
            row["mfa_secret_fingerprint"] if has_fingerprint else None
        )

        if stored_secret is None:
            if stored_fingerprint is not None:
                raise MFASecretMigrationError(
                    "A user has an MFA fingerprint without an MFA secret."
                )
            continue

        if not isinstance(stored_secret, str):
            raise MFASecretMigrationError(
                "A stored MFA secret has an unsupported database type."
            )

        if stored_secret.startswith(MFA_SECRET_VERSION_PREFIX):
            plaintext = decrypt_mfa_secret(stored_secret, encryption_key)
            encrypted = stored_secret
        elif stored_secret.startswith("fernet:"):
            raise MFASecretMigrationError(
                "A stored MFA secret uses an unsupported encryption version."
            )
        else:
            plaintext = stored_secret
            encrypted = encrypt_mfa_secret(plaintext, encryption_key)

        fingerprint = fingerprint_mfa_secret(plaintext, encryption_key)
        previous_user_id = seen_fingerprints.get(fingerprint)
        if previous_user_id is not None and previous_user_id != user_id:
            raise MFASecretMigrationError(
                "Duplicate MFA secrets were found; no records were changed."
            )
        seen_fingerprints[fingerprint] = user_id
        secrets_found += 1

        if encrypted != stored_secret or fingerprint != stored_fingerprint:
            updates.append(
                (user_id, stored_secret, encrypted, fingerprint)
            )

    secret_length = getattr(column_by_name["mfa_secret"]["type"], "length", None)
    widen_secret_column = (
        connection.dialect.name == "postgresql"
        and secret_length is not None
        and secret_length < 255
    )

    return MigrationPlan(
        secrets_found=secrets_found,
        updates=tuple(updates),
        add_fingerprint_column=not has_fingerprint,
        widen_secret_column=widen_secret_column,
    )


def migrate_existing_mfa_secrets(
    connection,
    encryption_key: str,
) -> MigrationSummary:
    validate_mfa_encryption_key(encryption_key)

    if connection.dialect.name == "sqlite":
        connection.exec_driver_sql("BEGIN IMMEDIATE")
    elif connection.dialect.name == "postgresql":
        if not inspect(connection).has_table("users"):
            raise MFASecretMigrationError(
                "The selected database does not contain a users table."
            )
        connection.exec_driver_sql(
            "LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE"
        )

    plan = _prepare_migration(connection, encryption_key)

    if connection.dialect.name == "sqlite":
        connection.exec_driver_sql(
            "UPDATE users SET id = id WHERE 0"
        )

    if plan.add_fingerprint_column:
        connection.exec_driver_sql(
            "ALTER TABLE users ADD COLUMN "
            "mfa_secret_fingerprint VARCHAR(64)"
        )

    if plan.widen_secret_column:
        connection.exec_driver_sql(
            "ALTER TABLE users ALTER COLUMN mfa_secret TYPE VARCHAR(255)"
        )

    update_statement = text(
        "UPDATE users "
        "SET mfa_secret = :encrypted, "
        "mfa_secret_fingerprint = :fingerprint "
        "WHERE id = :user_id AND mfa_secret = :stored"
    )
    for user_id, stored, encrypted, fingerprint in plan.updates:
        result = connection.execute(
            update_statement,
            {
                "user_id": user_id,
                "stored": stored,
                "encrypted": encrypted,
                "fingerprint": fingerprint,
            },
        )
        if result.rowcount != 1:
            raise MFASecretMigrationError(
                "An MFA secret changed during migration; no partial migration is safe."
            )

    connection.exec_driver_sql(
        "CREATE UNIQUE INDEX IF NOT EXISTS "
        "uq_users_mfa_secret_fingerprint "
        "ON users (mfa_secret_fingerprint)"
    )

    return MigrationSummary(
        secrets_found=plan.secrets_found,
        secrets_updated=len(plan.updates),
        fingerprint_column_added=plan.add_fingerprint_column,
        secret_column_widened=plan.widen_secret_column,
    )


def _parse_url(value: str, variable_name: str) -> URL:
    try:
        url = make_url(value)
    except ArgumentError:
        raise RuntimeError(
            f"{variable_name} must be a valid database URL."
        ) from None

    if url.get_backend_name() not in {"postgresql", "sqlite"}:
        raise RuntimeError(
            f"{variable_name} must target PostgreSQL or SQLite."
        )
    if url.get_backend_name() == "postgresql":
        url = url.set(drivername="postgresql+psycopg")
        if not url.host or not url.database:
            raise RuntimeError(
                f"{variable_name} must include a PostgreSQL host and database."
            )
    elif not url.database:
        raise RuntimeError(f"{variable_name} must identify a SQLite database.")

    return url


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Encrypt existing SECURECORE TOTP secrets transactionally."
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply the migration; default behavior is read-only dry run.",
    )
    parser.add_argument(
        "--confirm-database",
        help="Exact database name required before applying changes.",
    )
    parser.add_argument(
        "--allow-configured-database",
        action="store_true",
        help="Allow the explicit migration URL to match DATABASE_URL.",
    )
    args = parser.parse_args(argv)

    migration_url_value = os.getenv("MFA_MIGRATION_DATABASE_URL", "").strip()
    encryption_key = os.getenv("MFA_ENCRYPTION_KEY", "").strip()
    if not migration_url_value or not encryption_key:
        raise RuntimeError(
            "Set MFA_MIGRATION_DATABASE_URL and MFA_ENCRYPTION_KEY explicitly."
        )

    migration_url = _parse_url(
        migration_url_value,
        "MFA_MIGRATION_DATABASE_URL",
    )
    validate_mfa_encryption_key(encryption_key)

    configured_database_url = _configured_database_url()
    matches_configured_database = False
    if configured_database_url:
        configured_url = _parse_url(
            configured_database_url,
            "configured DATABASE_URL",
        )
        matches_configured_database = (
            _database_identity(migration_url)
            == _database_identity(configured_url)
        )

    if matches_configured_database and not (
        args.apply and args.allow_configured_database
    ):
        raise RuntimeError(
            "The target matches DATABASE_URL; an explicit apply and "
            "allow-configured-database confirmation are required."
        )
    if args.allow_configured_database and not args.apply:
        raise RuntimeError(
            "--allow-configured-database is valid only with --apply."
        )
    if args.apply and args.confirm_database != migration_url.database:
        raise RuntimeError(
            "--apply requires --confirm-database to exactly match the target."
        )

    engine = create_engine(
        migration_url,
        pool_pre_ping=True,
        hide_parameters=True,
    )
    try:
        if args.apply:
            with engine.begin() as connection:
                summary = migrate_existing_mfa_secrets(
                    connection,
                    encryption_key,
                )
            print(
                "Migration committed: "
                f"{summary.secrets_updated} MFA secrets encrypted or repaired; "
                f"{summary.secrets_found} secrets verified."
            )
        else:
            with engine.connect() as connection:
                plan = _prepare_migration(connection, encryption_key)
            print(
                "Dry run complete: "
                f"{plan.secrets_found} MFA secrets verified; "
                f"{len(plan.updates)} require encryption or fingerprint repair; "
                f"fingerprint column addition required="
                f"{plan.add_fingerprint_column}; "
                f"secret column widening required={plan.widen_secret_column}."
            )
    finally:
        engine.dispose()

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (MFAEncryptionError, MFASecretMigrationError, RuntimeError, SQLAlchemyError) as error:
        sys.stderr.write(
            f"MFA migration stopped safely ({type(error).__name__}); "
            "no credentials or MFA secret values were displayed.\n"
        )
        raise SystemExit(1) from None
