import os
import secrets

from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError


LOCAL_DATABASE_NAME = "securecore_mfa_test"
LOCAL_DATABASE_HOST = "127.0.0.1"
LOCAL_DATABASE_PORT = 5432


def _local_database_url() -> str:
    configured_url = os.getenv("SECURECORE_LOCAL_DATABASE_URL", "").strip()
    if not configured_url:
        return URL.create(
            "postgresql+psycopg",
            host=LOCAL_DATABASE_HOST,
            port=LOCAL_DATABASE_PORT,
            database=LOCAL_DATABASE_NAME,
        ).render_as_string()

    try:
        parsed_url = make_url(configured_url)
    except (ArgumentError, TypeError, ValueError):
        raise RuntimeError(
            "SECURECORE_LOCAL_DATABASE_URL must target the local "
            "securecore_mfa_test database."
        ) from None

    if (
        parsed_url.get_backend_name() != "postgresql"
        or parsed_url.host not in {LOCAL_DATABASE_HOST, "localhost"}
        or parsed_url.database != LOCAL_DATABASE_NAME
        or parsed_url.port not in {None, LOCAL_DATABASE_PORT}
    ):
        raise RuntimeError(
            "SECURECORE_LOCAL_DATABASE_URL must target the local "
            "securecore_mfa_test database."
        )

    return parsed_url.set(
        drivername="postgresql+psycopg",
        host=LOCAL_DATABASE_HOST,
        port=LOCAL_DATABASE_PORT,
        database=LOCAL_DATABASE_NAME,
        query={},
    ).render_as_string(hide_password=False)


def _required_mfa_key() -> str:
    key = os.getenv("SECURECORE_LOCAL_MFA_ENCRYPTION_KEY", "").strip()
    if not key:
        raise RuntimeError(
            "Set SECURECORE_LOCAL_MFA_ENCRYPTION_KEY to the existing key "
            "for this local database. Do not generate a replacement for "
            "existing encrypted MFA secrets."
        )
    return key


def create_local_app():
    database_url = _local_database_url()
    mfa_key = _required_mfa_key()

    for name in tuple(os.environ):
        if name.startswith("PG"):
            os.environ.pop(name, None)

    os.environ.update(
        {
            "PYTHON_DOTENV_DISABLED": "1",
            "APP_ENV": "development",
            "DATABASE_URL": "",
            "SECRET_KEY": secrets.token_urlsafe(48),
            "MFA_ENCRYPTION_KEY": mfa_key,
            "RATELIMIT_STORAGE_URI": "memory://",
            "FLASK_DEBUG": "false",
            "SESSION_COOKIE_SECURE": "false",
            "TRUSTED_PROXY_COUNT": "0",
            "DEMO_ADMIN_ENABLED": "false",
        }
    )

    from app import create_app

    return create_app(
        {
            "APP_ENV": "development",
            "DATABASE_URL": database_url,
            "SQLALCHEMY_DATABASE_URI": database_url,
            "SECRET_KEY": os.environ["SECRET_KEY"],
            "MFA_ENCRYPTION_KEY": mfa_key,
            "RATELIMIT_STORAGE_URI": "memory://",
            "FLASK_DEBUG": False,
            "SESSION_COOKIE_SECURE": False,
            "TRUSTED_PROXY_COUNT": 0,
            "DEMO_ADMIN_ENABLED": False,
            "AUTO_CREATE_DB_SCHEMA": False,
        }
    )


if __name__ == "__main__":
    try:
        app = create_local_app()
    except RuntimeError as error:
        raise SystemExit(str(error)) from None
    app.run(host=LOCAL_DATABASE_HOST, port=5000, debug=False)
