from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import Column, Integer, MetaData, Table, create_engine, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.engine import make_url
from sqlalchemy.schema import CreateTable

import app.models
from scripts.migrate_sqlite_to_supabase import (
    DestinationPreflightError,
    PUBLIC_SCHEMA,
    build_public_metadata,
    create_destination_engine,
    main as migration_main,
    inventory_public_objects,
    require_empty_public_schema,
    source_read_snapshot,
    validate_destination_options,
    validate_created_object_privileges,
    validate_public_schema_privileges,
)


class FakeResult:
    def __init__(self, *, mapping=None, scalar=None, rows=()):
        self.mapping = mapping
        self.scalar = scalar
        self.rows = rows

    def mappings(self):
        return self

    def one(self):
        return self.mapping

    def scalar_one_or_none(self):
        return self.scalar

    def all(self):
        return self.rows


class FakeConnection:
    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    def execute(self, statement, parameters=None):
        self.calls.append((statement, parameters))
        return self.results.pop(0)


class SupabaseMigrationPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.destination_url = make_url(
            "postgresql+psycopg://user:pass@db.example.test:6543/postgres"
            "?sslmode=verify-full&sslrootcert=%2Fsecure%2Fsupabase-ca.crt"
        )
        self.confirmation = "db.example.test:6543/postgres"

    def test_execute_requires_destination_confirmation(self) -> None:
        with self.assertRaisesRegex(
            SystemExit,
            "--execute requires --confirm-destination",
        ):
            validate_destination_options(
                self.destination_url,
                "",
                execute=True,
                confirmation=None,
                allow_configured_database=False,
            )

    def test_incorrect_destination_confirmation_is_rejected(self) -> None:
        with self.assertRaisesRegex(
            SystemExit,
            "--confirm-destination must exactly match",
        ):
            validate_destination_options(
                self.destination_url,
                "",
                execute=True,
                confirmation="other.example.test:6543/postgres",
                allow_configured_database=False,
            )

    def test_configured_database_requires_explicit_override(self) -> None:
        configured_url = (
            "postgresql://user:pass@DB.EXAMPLE.TEST:6543/postgres"
            "?sslmode=verify-full&sslrootcert=%2Fsecure%2Fsupabase-ca.crt"
        )

        with self.assertRaisesRegex(
            SystemExit,
            "matches DATABASE_URL",
        ):
            validate_destination_options(
                self.destination_url,
                configured_url,
                execute=True,
                confirmation=self.confirmation,
                allow_configured_database=False,
            )

    def test_configured_database_accepts_explicit_confirmed_override(self) -> None:
        configured_url = (
            "postgresql://user:pass@db.example.test:6543/postgres"
            "?sslmode=verify-full&sslrootcert=%2Fsecure%2Fsupabase-ca.crt"
        )

        validate_destination_options(
            self.destination_url,
            configured_url,
            execute=True,
            confirmation=self.confirmation,
            allow_configured_database=True,
        )

    def test_uncertain_destination_identity_requires_explicit_acknowledgment(
        self,
    ) -> None:
        configured_url = (
            "postgresql://user:pass@other.example.test:6543/postgres"
        )

        with self.assertRaisesRegex(
            SystemExit,
            "--accept-uncertain-destination",
        ):
            validate_destination_options(
                self.destination_url,
                configured_url,
                execute=True,
                confirmation=self.confirmation,
                allow_configured_database=False,
            )

        validate_destination_options(
            self.destination_url,
            configured_url,
            execute=True,
            confirmation=self.confirmation,
            allow_configured_database=False,
            accept_uncertain_destination=True,
        )

        validate_destination_options(
            self.destination_url,
            configured_url,
            execute=False,
            confirmation=None,
            allow_configured_database=False,
        )

    def test_execute_without_configured_url_requires_identity_acknowledgment(
        self,
    ) -> None:
        with self.assertRaisesRegex(
            SystemExit,
            "--accept-uncertain-destination",
        ):
            validate_destination_options(
                self.destination_url,
                "",
                execute=True,
                confirmation=self.confirmation,
                allow_configured_database=False,
            )

    def test_missing_explicit_destination_does_not_create_an_engine(self) -> None:
        with patch.dict(
            os.environ,
            {"SUPABASE_MIGRATION_DATABASE_URL": ""},
        ), patch.object(
            sys,
            "argv",
            ["migrate_sqlite_to_supabase.py"],
        ), patch(
            "config.Config.SQLALCHEMY_DATABASE_URI",
            "postgresql+psycopg://user:pass@db.example.test/postgres",
        ), patch(
            "config.Config.DATABASE_URL",
            "postgresql+psycopg://user:pass@db.example.test/postgres",
        ), patch(
            "scripts.migrate_sqlite_to_supabase.create_engine"
        ) as create_engine:
            with self.assertRaisesRegex(
                SystemExit,
                "Set SUPABASE_MIGRATION_DATABASE_URL explicitly",
            ):
                migration_main()

        create_engine.assert_not_called()

    def test_migration_failure_is_sanitized_and_rolls_back(self) -> None:
        class FakeSourceEngine:
            def dispose(self):
                pass

        class FakeDestinationEngine:
            def __init__(self):
                self.rolled_back = False

            def connect(self):
                return nullcontext(object())

            def begin(self):
                return self.transaction()

            def dispose(self):
                pass

            @contextmanager
            def transaction(self):
                try:
                    yield object()
                except Exception:
                    self.rolled_back = True
                    raise

        class FailingMetadata:
            def create_all(self, *_args, **_kwargs):
                raise RuntimeError("sensitive database failure details")

        destination_engine = FakeDestinationEngine()
        destination_url = (
            "postgresql+psycopg://user:password@db.example.test:6543/postgres"
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            source_path = Path(temporary_directory) / "source.db"
            source_path.touch()
            stdout = StringIO()
            stderr = StringIO()
            with patch.dict(
                os.environ,
                {"SUPABASE_MIGRATION_DATABASE_URL": destination_url},
            ), patch.object(
                sys,
                "argv",
                [
                    "migrate_sqlite_to_supabase.py",
                    "--execute",
                    "--confirm-destination",
                    self.confirmation,
                    "--accept-uncertain-destination",
                ],
            ), patch(
                "config.Config.DATABASE_URL",
                "",
            ), patch(
                "config._parse_production_database_url",
                return_value=(destination_url, self.destination_url),
            ), patch(
                "scripts.migrate_sqlite_to_supabase.SOURCE",
                source_path,
            ), patch(
                "scripts.migrate_sqlite_to_supabase.create_engine",
                return_value=FakeSourceEngine(),
            ), patch(
                "scripts.migrate_sqlite_to_supabase.create_destination_engine",
                return_value=destination_engine,
            ), patch(
                "scripts.migrate_sqlite_to_supabase.source_read_snapshot",
                return_value=nullcontext((object(), None, {})),
            ), patch(
                "scripts.migrate_sqlite_to_supabase.build_public_metadata",
                return_value=FailingMetadata(),
            ), patch(
                "scripts.migrate_sqlite_to_supabase.require_empty_public_schema"
            ), patch(
                "scripts.migrate_sqlite_to_supabase.validate_public_schema_privileges"
            ), redirect_stdout(stdout), redirect_stderr(stderr):
                with self.assertRaises(SystemExit) as error:
                    migration_main()

        self.assertEqual(error.exception.code, 1)
        self.assertTrue(destination_engine.rolled_back)
        self.assertIn("MIGRATION FAILED.", stdout.getvalue())
        self.assertIn("transaction was rolled back", stdout.getvalue())
        self.assertNotIn("sensitive database failure details", stdout.getvalue())
        self.assertNotIn("sensitive database failure details", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_destination_engine_reuses_configured_engine_options(self) -> None:
        configured_options = {
            "pool_pre_ping": True,
            "pool_size": 3,
            "max_overflow": 7,
            "hide_parameters": False,
            "connect_args": {
                "sslmode": "verify-full",
                "sslrootcert": "/secure/supabase-ca.crt",
                "prepare_threshold": None,
            },
        }

        with patch(
            "config.Config.SQLALCHEMY_ENGINE_OPTIONS",
            configured_options,
        ):
            with patch(
                "scripts.migrate_sqlite_to_supabase.create_engine"
            ) as create_engine:
                create_destination_engine(
                    "postgresql+psycopg://user:pass@host:6543/database"
                    "?sslmode=verify-full"
                    "&sslrootcert=%2Fsecure%2Fsupabase-ca.crt"
                )

        create_engine.assert_called_once_with(
            "postgresql+psycopg://user:pass@host:6543/database"
            "?sslmode=verify-full"
            "&sslrootcert=%2Fsecure%2Fsupabase-ca.crt",
            pool_pre_ping=True,
            pool_size=3,
            max_overflow=7,
            hide_parameters=True,
            connect_args={
                "sslmode": "verify-full",
                "sslrootcert": "/secure/supabase-ca.crt",
                "prepare_threshold": None,
            },
        )

    def test_inventory_rejects_tables_views_and_sequences(self) -> None:
        for object_type in (
            "table",
            "view",
            "materialized view",
            "sequence",
            "foreign table",
        ):
            with self.subTest(object_type=object_type):
                connection = FakeConnection(
                    [
                        FakeResult(
                            rows=((object_type, "private_object_name"),)
                        )
                    ]
                )

                with self.assertRaises(DestinationPreflightError) as error:
                    require_empty_public_schema(connection)

                self.assertNotIn("private_object_name", str(error.exception))
                self.assertEqual(
                    inventory_public_objects(
                        FakeConnection(
                            [
                                FakeResult(
                                    rows=((object_type, "private_object_name"),)
                                )
                            ]
                        )
                    ),
                    ((object_type, "private_object_name"),),
                )

    def test_empty_schema_inventory_passes(self) -> None:
        connection = FakeConnection([FakeResult()])

        require_empty_public_schema(connection)

        self.assertEqual(len(connection.calls), 1)
        self.assertEqual(connection.calls[0][1], {"schema": PUBLIC_SCHEMA})

    def test_model_tables_and_foreign_keys_are_public_qualified(self) -> None:
        metadata = build_public_metadata()

        self.assertEqual(
            {table.schema for table in metadata.tables.values()},
            {PUBLIC_SCHEMA},
        )
        self.assertEqual(
            {foreign_key.column.table.fullname
             for table in metadata.tables.values()
             for foreign_key in table.foreign_keys},
            {f"{PUBLIC_SCHEMA}.users"},
        )

        ddl = str(
            CreateTable(metadata.tables[f"{PUBLIC_SCHEMA}.login_attempts"])
            .compile(dialect=postgresql.dialect())
        )
        self.assertIn("CREATE TABLE public.login_attempts", ddl)
        self.assertIn("REFERENCES public.users", ddl)

    def test_missing_schema_privileges_fail_generically(self) -> None:
        connection = FakeConnection(
            [
                FakeResult(
                    mapping={
                        "schema_exists": True,
                        "can_use_schema": True,
                        "can_create_objects": False,
                    }
                )
            ]
        )

        with self.assertRaisesRegex(
            DestinationPreflightError,
            "lacks required public schema privileges",
        ):
            validate_public_schema_privileges(connection)

    def test_missing_table_or_sequence_privileges_fail_generically(self) -> None:
        metadata = MetaData()
        Table(
            "users",
            metadata,
            Column("id", Integer, primary_key=True),
            schema=PUBLIC_SCHEMA,
        )

        cases = (
            (
                [FakeResult(mapping={"can_select": True, "can_insert": False})],
                "lacks required table privileges",
            ),
            (
                [
                    FakeResult(mapping={"can_select": True, "can_insert": True}),
                    FakeResult(scalar=None),
                ],
                "Could not verify required destination sequence privileges",
            ),
            (
                [
                    FakeResult(mapping={"can_select": True, "can_insert": True}),
                    FakeResult(scalar="public.users_id_seq"),
                    FakeResult(mapping={"can_use": True, "can_update": False}),
                ],
                "lacks required sequence privileges",
            ),
        )
        for responses, expected_error in cases:
            with self.subTest(expected_error=expected_error):
                with self.assertRaisesRegex(
                    DestinationPreflightError, expected_error
                ):
                    validate_created_object_privileges(
                        FakeConnection(responses),
                        metadata,
                    )

    def test_successful_schema_table_and_sequence_preflight(self) -> None:
        metadata = MetaData()
        Table(
            "users",
            metadata,
            Column("id", Integer, primary_key=True),
            schema=PUBLIC_SCHEMA,
        )
        connection = FakeConnection(
            [
                FakeResult(
                    mapping={
                        "schema_exists": True,
                        "can_use_schema": True,
                        "can_create_objects": True,
                    }
                ),
                FakeResult(mapping={"can_select": True, "can_insert": True}),
                FakeResult(scalar="public.users_id_seq"),
                FakeResult(mapping={"can_use": True, "can_update": True}),
            ]
        )

        validate_public_schema_privileges(connection)
        validate_created_object_privileges(connection, metadata)

        self.assertEqual(len(connection.calls), 4)
        self.assertEqual(
            connection.calls[1][1],
            {"table_name": "public.users"},
        )

    def test_source_counts_and_copy_use_the_same_read_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            source_path = os.path.join(temporary_directory, "source.db")
            writer = sqlite3.connect(source_path)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                for table_name in (
                    "users",
                    "login_attempts",
                    "security_events",
                    "user_login_sessions",
                    "simulation_events",
                ):
                    writer.execute(
                        f"CREATE TABLE {table_name} "
                        "(id INTEGER PRIMARY KEY)"
                    )
                    writer.execute(
                        f"INSERT INTO {table_name} (id) VALUES (1)"
                    )
                writer.commit()
            finally:
                writer.close()

            source_engine = create_engine(
                f"sqlite:///{source_path.replace(os.sep, '/')}"
            )
            try:
                with source_read_snapshot(
                    source_engine,
                    "unused-without-mfa-column",
                ) as (source_connection, source_metadata, source_counts):
                    self.assertTrue(source_connection.in_transaction())
                    self.assertEqual(
                        source_counts,
                        {
                            "users": 1,
                            "login_attempts": 1,
                            "security_events": 1,
                            "user_login_sessions": 1,
                            "simulation_events": 1,
                        },
                    )

                    writer = sqlite3.connect(source_path)
                    try:
                        for table_name in source_counts:
                            writer.execute(
                                f"INSERT INTO {table_name} (id) VALUES (2)"
                            )
                        writer.commit()
                    finally:
                        writer.close()

                    copied_rows = {
                        table_name: source_connection.execute(
                            select(source_metadata.tables[table_name])
                        ).mappings().all()
                        for table_name in source_counts
                    }

                    self.assertEqual(
                        {
                            table_name: len(rows)
                            for table_name, rows in copied_rows.items()
                        },
                        source_counts,
                    )
                    self.assertTrue(
                        all(
                            [row["id"] for row in rows] == [1]
                            for rows in copied_rows.values()
                        )
                    )
            finally:
                source_engine.dispose()


if __name__ == "__main__":
    unittest.main()
