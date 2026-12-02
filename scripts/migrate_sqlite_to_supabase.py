

import argparse
from contextlib import contextmanager
import os
import sys
from pathlib import Path

# Add project root to Python import path.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sqlalchemy import MetaData, create_engine, func, select, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError, SQLAlchemyError

from app.mfa_crypto import (
    MFA_SECRET_VERSION_PREFIX,
    MFAEncryptionError,
    decrypt_mfa_secret,
)
from app.extensions import db
import app.models


TABLES = [
    "users",
    "login_attempts",
    "security_events",
    "user_login_sessions",
    "simulation_events",
]

SOURCE = ROOT / "instance" / "secure_login.db"
PUBLIC_SCHEMA = "public"

PUBLIC_RELATION_INVENTORY = text(
    """
    SELECT
        CASE c.relkind
            WHEN 'r' THEN 'table'
            WHEN 'p' THEN 'partitioned table'
            WHEN 'v' THEN 'view'
            WHEN 'm' THEN 'materialized view'
            WHEN 'S' THEN 'sequence'
            WHEN 'f' THEN 'foreign table'
        END AS object_type,
        c.relname AS object_name
    FROM pg_catalog.pg_class AS c
    JOIN pg_catalog.pg_namespace AS n
        ON n.oid = c.relnamespace
    WHERE n.nspname = :schema
      AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
    ORDER BY c.relkind, c.relname
    """
)


class MFASecretPreflightError(RuntimeError):
    pass


class DestinationPreflightError(RuntimeError):
    pass


def build_public_metadata() -> MetaData:
    metadata = MetaData()
    for name in TABLES:
        db.metadata.tables[name].to_metadata(
            metadata,
            schema=PUBLIC_SCHEMA,
        )
    return metadata


def inventory_public_objects(connection) -> tuple[tuple[str, str], ...]:
    try:
        rows = connection.execute(
            PUBLIC_RELATION_INVENTORY,
            {"schema": PUBLIC_SCHEMA},
        ).all()
    except SQLAlchemyError:
        raise DestinationPreflightError(
            "Could not safely inventory destination schema objects."
        ) from None

    return tuple((row[0], row[1]) for row in rows)


def require_empty_public_schema(connection) -> None:
    if inventory_public_objects(connection):
        raise DestinationPreflightError(
            "Destination public schema contains existing objects; "
            "no migration writes were made."
        )


def validate_public_schema_privileges(connection) -> None:
    try:
        privileges = connection.execute(
            text(
                """
                SELECT
                    target.schema_oid IS NOT NULL AS schema_exists,
                    CASE
                        WHEN target.schema_oid IS NULL THEN false
                        ELSE has_schema_privilege(
                            current_user, target.schema_oid, 'USAGE'
                        )
                    END AS can_use_schema,
                    CASE
                        WHEN target.schema_oid IS NULL THEN false
                        ELSE has_schema_privilege(
                            current_user, target.schema_oid, 'CREATE'
                        )
                    END AS can_create_objects
                FROM (
                    SELECT to_regnamespace(:schema) AS schema_oid
                ) AS target
                """
            ),
            {"schema": PUBLIC_SCHEMA},
        ).mappings().one()
    except SQLAlchemyError:
        raise DestinationPreflightError(
            "Could not verify required destination schema privileges."
        ) from None

    if not all(
        privileges[name]
        for name in ("schema_exists", "can_use_schema", "can_create_objects")
    ):
        raise DestinationPreflightError(
            "Destination role lacks required public schema privileges."
        )


def validate_created_object_privileges(
    connection,
    destination_metadata: MetaData,
) -> None:
    for table in destination_metadata.tables.values():
        try:
            table_privileges = connection.execute(
                text(
                    """
                    SELECT
                        has_table_privilege(
                            current_user,
                            CAST(:table_name AS regclass),
                            'SELECT'
                        ) AS can_select,
                        has_table_privilege(
                            current_user,
                            CAST(:table_name AS regclass),
                            'INSERT'
                        ) AS can_insert
                    """
                ),
                {"table_name": table.fullname},
            ).mappings().one()
        except SQLAlchemyError:
            raise DestinationPreflightError(
                "Could not verify required destination table privileges."
            ) from None

        if not table_privileges["can_select"] or not table_privileges["can_insert"]:
            raise DestinationPreflightError(
                "Destination role lacks required table privileges."
            )

        try:
            sequence_name = connection.execute(
                text(
                    "SELECT pg_get_serial_sequence(:table_name, 'id')"
                ),
                {"table_name": table.fullname},
            ).scalar_one_or_none()
        except SQLAlchemyError:
            raise DestinationPreflightError(
                "Could not verify required destination sequence privileges."
            ) from None

        if not sequence_name:
            raise DestinationPreflightError(
                "Could not verify required destination sequence privileges."
            )

        try:
            sequence_privileges = connection.execute(
                text(
                    """
                    SELECT
                        has_sequence_privilege(
                            current_user,
                            CAST(:sequence_name AS regclass),
                            'USAGE'
                        ) AS can_use,
                        has_sequence_privilege(
                            current_user,
                            CAST(:sequence_name AS regclass),
                            'UPDATE'
                        ) AS can_update
                    """
                ),
                {"sequence_name": sequence_name},
            ).mappings().one()
        except SQLAlchemyError:
            raise DestinationPreflightError(
                "Could not verify required destination sequence privileges."
            ) from None

        if not sequence_privileges["can_use"] or not sequence_privileges["can_update"]:
            raise DestinationPreflightError(
                "Destination role lacks required sequence privileges."
            )


def validate_source_mfa_secrets(
    source_connection,
    users_table,
    encryption_key: str,
) -> None:
    if "mfa_secret" not in users_table.c:
        return

    stored_secrets = source_connection.execute(
        select(users_table.c.mfa_secret).where(
            users_table.c.mfa_secret.is_not(None)
        )
    ).scalars()

    for stored_secret in stored_secrets:
        if (
            not isinstance(stored_secret, str)
            or not stored_secret.startswith(MFA_SECRET_VERSION_PREFIX)
        ):
            raise MFASecretPreflightError(
                "SQLite source contains a plaintext or unsupported MFA secret."
            )

        try:
            plaintext = decrypt_mfa_secret(stored_secret, encryption_key)
        except MFAEncryptionError:
            raise MFASecretPreflightError(
                "SQLite source contains a malformed or unverifiable MFA secret."
            ) from None

        if not plaintext:
            raise MFASecretPreflightError(
                "SQLite source contains a malformed or unverifiable MFA secret."
            )


@contextmanager
def source_read_snapshot(source_engine, encryption_key: str):
    with source_engine.connect() as source_connection:
        with source_connection.begin():
            source_connection.exec_driver_sql("BEGIN")

            source_metadata = MetaData()
            source_metadata.reflect(bind=source_connection, only=TABLES)

            if set(source_metadata.tables) != set(TABLES):
                stop("SQLite source is missing one or more expected tables.")

            validate_source_mfa_secrets(
                source_connection,
                source_metadata.tables["users"],
                encryption_key,
            )

            violations = source_connection.exec_driver_sql(
                "PRAGMA foreign_key_check"
            ).fetchall()
            if violations:
                stop(f"SQLite has {len(violations)} foreign-key violations.")

            source_counts = {
                name: source_connection.execute(
                    select(func.count()).select_from(
                        source_metadata.tables[name]
                    )
                ).scalar_one()
                for name in TABLES
            }

            yield source_connection, source_metadata, source_counts


def stop(message):
    raise SystemExit(f"STOP: {message}")


def destination_confirmation(url: URL) -> str:
    host = url.host or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{host}:{url.port or 5432}/{url.database or ''}"


def _database_identity(url: URL) -> tuple[str, str, int | None, str]:
    backend = url.get_backend_name()
    return (
        backend,
        (url.host or "").casefold(),
        url.port or (5432 if backend == "postgresql" else None),
        url.database or "",
    )


def validate_destination_options(
    destination_url: URL,
    configured_database_url: str,
    *,
    execute: bool,
    confirmation: str | None,
    allow_configured_database: bool,
    accept_uncertain_destination: bool = False,
) -> None:
    if allow_configured_database and not execute:
        stop("--allow-configured-database is valid only with --execute.")

    expected_confirmation = destination_confirmation(destination_url)
    if execute and not confirmation:
        stop(
            "--execute requires --confirm-destination "
            f"{expected_confirmation}."
        )
    if confirmation and confirmation != expected_confirmation:
        stop(
            "--confirm-destination must exactly match "
            f"{expected_confirmation}."
        )

    if configured_database_url:
        try:
            configured_url = make_url(configured_database_url)
        except (ArgumentError, TypeError, ValueError):
            stop(
                "Could not safely compare the migration destination with "
                "DATABASE_URL."
            )

        if (
            _database_identity(destination_url)
            == _database_identity(configured_url)
            and not (execute and allow_configured_database)
        ):
            stop(
                "The migration destination matches DATABASE_URL; pass "
                "--execute, --allow-configured-database, and the exact "
                "--confirm-destination to proceed."
            )
        if (
            execute
            and _database_identity(destination_url)
            != _database_identity(configured_url)
            and not accept_uncertain_destination
        ):
            stop(
                "Could not verify that the migration destination is distinct "
                "from DATABASE_URL; pass --accept-uncertain-destination "
                "only after reviewing both connection URLs."
            )
    elif execute and not accept_uncertain_destination:
        stop(
            "Could not verify the migration destination identity without "
            "DATABASE_URL; pass --accept-uncertain-destination only after "
            "reviewing the destination connection URL."
        )


def create_destination_engine(destination_url: str):
    from config import Config, _database_engine_options

    engine_options = _database_engine_options(
        destination_url,
        Config.SQLALCHEMY_ENGINE_OPTIONS,
    )
    engine_options["hide_parameters"] = True
    return create_engine(destination_url, **engine_options)


def main():
    from config import Config, _parse_production_database_url

    parser = argparse.ArgumentParser(
        description="Migrate SecureCore SQLite data to Supabase PostgreSQL."
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Create destination tables and migrate records.",
    )
    parser.add_argument(
        "--confirm-destination",
        metavar="HOST:PORT/DATABASE",
        help="Confirm the exact PostgreSQL destination host, port, and database.",
    )
    parser.add_argument(
        "--allow-configured-database",
        action="store_true",
        help=(
            "Allow a destination matching DATABASE_URL; requires --execute "
            "and --confirm-destination."
        ),
    )
    parser.add_argument(
        "--accept-uncertain-destination",
        action="store_true",
        help=(
            "Acknowledge that differing or unavailable URL details cannot "
            "verify database identity; for --execute only."
        ),
    )
    args = parser.parse_args()

    destination_url_value = os.getenv(
        "SUPABASE_MIGRATION_DATABASE_URL",
        "",
    ).strip()
    if not destination_url_value:
        stop("Set SUPABASE_MIGRATION_DATABASE_URL explicitly.")

    destination_url_value, parsed_destination_url = (
        _parse_production_database_url(
            destination_url_value,
            "SUPABASE_MIGRATION_DATABASE_URL",
        )
    )
    validate_destination_options(
        parsed_destination_url,
        Config.DATABASE_URL.strip(),
        execute=args.execute,
        confirmation=args.confirm_destination,
        allow_configured_database=args.allow_configured_database,
        accept_uncertain_destination=args.accept_uncertain_destination,
    )

    if not SOURCE.is_file():
        stop(f"SQLite source not found: {SOURCE}")

    if set(db.metadata.tables) != set(TABLES):
        stop("Model table list does not match the expected five tables.")

    destination_metadata = build_public_metadata()

    source_engine = create_engine(f"sqlite:///{SOURCE.as_posix()}")
    destination_engine = create_destination_engine(destination_url_value)

    try:
        with source_read_snapshot(
            source_engine,
            Config.MFA_ENCRYPTION_KEY,
        ) as (source_connection, source_metadata, source_counts):
            # Confirm destination is empty and the migration role can create the
            # tables and sequences it will own.
            with destination_engine.connect() as destination_connection:
                require_empty_public_schema(destination_connection)
                validate_public_schema_privileges(destination_connection)

            print("SOURCE RECORD COUNTS")

            for name, count in source_counts.items():
                print(f"{name}: {count}")

            print("\nSOURCE TOTAL:", sum(source_counts.values()))
            print("SQLite foreign-key violations: 0")
            print("Supabase public schema: empty")

            if not args.execute:
                print("\nDRY RUN PASSED. No database changes were made.")
                print("Review the output before using --execute.")
                return

            print("\nStarting transactional migration...")

            # Keep the source snapshot active until the destination commits.
            with destination_engine.begin() as destination_connection:

                # Recheck destination inside the transaction.
                require_empty_public_schema(destination_connection)
                validate_public_schema_privileges(destination_connection)

                # PostgreSQL transactional table creation.
                destination_metadata.create_all(
                    destination_connection,
                    checkfirst=False,
                )
                validate_created_object_privileges(
                    destination_connection,
                    destination_metadata,
                )

                print("PostgreSQL tables created.")
                print("Copying records...")

                for name in TABLES:
                    source_table = source_metadata.tables[name]
                    target_table = destination_metadata.tables[
                        f"{PUBLIC_SCHEMA}.{name}"
                    ]

                    rows = source_connection.execute(
                        select(source_table)
                    ).mappings().all()

                    if rows:
                        destination_connection.execute(
                            target_table.insert(),
                            [dict(row) for row in rows],
                        )

                print("\nVALIDATING MIGRATION")

                # Verify record counts.
                for name in TABLES:
                    target_table = destination_metadata.tables[
                        f"{PUBLIC_SCHEMA}.{name}"
                    ]

                    actual = destination_connection.execute(
                        select(func.count()).select_from(target_table)
                    ).scalar_one()

                    expected = source_counts[name]

                    print(
                        f"{name}: expected={expected}, actual={actual}"
                    )

                    if actual != expected:
                        raise RuntimeError(
                            f"Record count mismatch in {name}."
                        )

                # Verify primary keys.
                for name in TABLES:
                    source_table = source_metadata.tables[name]
                    target_table = destination_metadata.tables[
                        f"{PUBLIC_SCHEMA}.{name}"
                    ]

                    source_ids = source_connection.execute(
                        select(source_table.c.id).order_by(
                            source_table.c.id
                        )
                    ).scalars().all()

                    target_ids = destination_connection.execute(
                        select(target_table.c.id).order_by(
                            target_table.c.id
                        )
                    ).scalars().all()

                    if source_ids != target_ids:
                        raise RuntimeError(
                            f"Primary-key mismatch in {name}."
                        )

                # Verify password hashes.
                source_users = source_connection.execute(
                    select(
                        source_metadata.tables["users"].c.id,
                        source_metadata.tables["users"].c.password_hash,
                    )
                ).all()

                target_users = destination_connection.execute(
                    select(
                        destination_metadata.tables[
                            f"{PUBLIC_SCHEMA}.users"
                        ].c.id,
                        destination_metadata.tables[
                            f"{PUBLIC_SCHEMA}.users"
                        ].c.password_hash,
                    )
                ).all()

                if dict(source_users) != dict(target_users):
                    raise RuntimeError(
                        "User password hashes do not match."
                    )

                # Verify foreign-key relationships.
                for name in [
                    "login_attempts",
                    "security_events",
                    "user_login_sessions",
                ]:
                    invalid = destination_connection.execute(
                        text(
                            f"""
                            SELECT COUNT(*)
                            FROM {PUBLIC_SCHEMA}.{name} child
                            LEFT JOIN {PUBLIC_SCHEMA}.users parent
                                ON child.user_id = parent.id
                            WHERE child.user_id IS NOT NULL
                              AND parent.id IS NULL
                            """
                        )
                    ).scalar_one()

                    if invalid:
                        raise RuntimeError(
                            f"Foreign-key validation failed for {name}."
                        )

                # Reset PostgreSQL ID sequences after validation.
                for name in TABLES:
                    target_table = destination_metadata.tables[
                        f"{PUBLIC_SCHEMA}.{name}"
                    ]

                    maximum_id = destination_connection.execute(
                        select(func.max(target_table.c.id))
                    ).scalar_one()

                    sequence = destination_connection.execute(
                        text(
                            "SELECT pg_get_serial_sequence(:table_name, 'id')"
                        ),
                        {"table_name": f"{PUBLIC_SCHEMA}.{name}"},
                    ).scalar_one()

                    if not sequence:
                        raise DestinationPreflightError(
                            "Could not verify required destination sequence."
                        )

                    if maximum_id is None:
                        destination_connection.execute(
                            text(
                                "SELECT setval("
                                "CAST(:seq AS regclass), 1, false)"
                            ),
                            {"seq": sequence},
                        )
                    else:
                        destination_connection.execute(
                            text(
                                "SELECT setval("
                                "CAST(:seq AS regclass), "
                                ":maximum, true)"
                            ),
                            {
                                "seq": sequence,
                                "maximum": maximum_id,
                            },
                        )

                print("\nAll migration validations passed.")

        # Reaching here means the transaction committed successfully.
        print("\nMIGRATION AND VALIDATION SUCCEEDED.")
        print("SQLite source was not modified.")

    except Exception:
        print("\nMIGRATION FAILED.")
        print("Any active PostgreSQL transaction was rolled back.")
        raise SystemExit(1) from None

    finally:
        source_engine.dispose()
        destination_engine.dispose()


if __name__ == "__main__":
    main()
