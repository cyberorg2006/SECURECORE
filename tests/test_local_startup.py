import os
import unittest
from unittest.mock import patch

from cryptography.fernet import Fernet
from sqlalchemy.engine import make_url

from run_local import (
    LOCAL_DATABASE_HOST,
    LOCAL_DATABASE_NAME,
    LOCAL_DATABASE_PORT,
    _local_database_url,
    _required_mfa_key,
    create_local_app,
)


class LocalStartupSafetyTests(unittest.TestCase):
    def test_default_database_url_is_the_local_demo_database(self) -> None:
        with patch.dict(os.environ, {"SECURECORE_LOCAL_DATABASE_URL": ""}):
            url = make_url(_local_database_url())

        self.assertEqual(url.get_backend_name(), "postgresql")
        self.assertEqual(url.host, LOCAL_DATABASE_HOST)
        self.assertEqual(url.port, LOCAL_DATABASE_PORT)
        self.assertEqual(url.database, LOCAL_DATABASE_NAME)

    def test_database_url_rejects_non_local_targets(self) -> None:
        with patch.dict(
            os.environ,
            {
                "SECURECORE_LOCAL_DATABASE_URL": (
                    "postgresql://db.example/securecore_mfa_test"
                )
            },
        ):
            with self.assertRaisesRegex(RuntimeError, "local"):
                _local_database_url()

    def test_database_url_rejects_a_different_local_database(self) -> None:
        with patch.dict(
            os.environ,
            {
                "SECURECORE_LOCAL_DATABASE_URL": (
                    "postgresql://127.0.0.1:5432/securecore"
                )
            },
        ):
            with self.assertRaisesRegex(RuntimeError, "securecore_mfa_test"):
                _local_database_url()

    def test_mfa_key_is_required_from_local_process_environment(self) -> None:
        with patch.dict(os.environ, {"SECURECORE_LOCAL_MFA_ENCRYPTION_KEY": ""}):
            with self.assertRaisesRegex(RuntimeError, "existing key"):
                _required_mfa_key()

    def test_local_app_routes_and_safe_configuration(self) -> None:
        test_key = Fernet.generate_key().decode("ascii")
        with patch.dict(
            os.environ,
            {
                "SECURECORE_LOCAL_DATABASE_URL": "",
                "SECURECORE_LOCAL_MFA_ENCRYPTION_KEY": test_key,
            },
        ):
            app = create_local_app()

        database_url = make_url(app.config["SQLALCHEMY_DATABASE_URI"])
        self.assertEqual(database_url.host, LOCAL_DATABASE_HOST)
        self.assertEqual(database_url.database, LOCAL_DATABASE_NAME)
        self.assertEqual(app.config["RATELIMIT_STORAGE_URI"], "memory://")
        self.assertFalse(app.config["FLASK_DEBUG"])
        self.assertFalse(app.config["SESSION_COOKIE_SECURE"])
        self.assertFalse(app.config["DEMO_ADMIN_ENABLED"])
        self.assertFalse(app.config["AUTO_CREATE_DB_SCHEMA"])

        client = app.test_client()
        for path in ("/", "/login", "/register"):
            with self.subTest(path=path):
                self.assertEqual(client.get(path).status_code, 200)


if __name__ == "__main__":
    unittest.main()
