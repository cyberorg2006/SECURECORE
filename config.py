


from ipaddress import ip_address
import os
import ssl
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit
from dotenv import load_dotenv
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError

# Load environment variables from the project root .env file
load_dotenv()


def _normalize_database_url(database_url: str) -> str:
    if database_url.startswith("postgres://"):
        return database_url.replace(
            "postgres://",
            "postgresql+psycopg://",
            1,
        )
    if database_url.startswith("postgresql://"):
        return database_url.replace(
            "postgresql://",
            "postgresql+psycopg://",
            1,
        )
    return database_url


def _parse_production_database_url(
    database_url: object,
    setting_name: str,
) -> tuple[str, URL]:
    error_message = (
        f"{setting_name} must be a valid PostgreSQL URL in production."
    )
    if not isinstance(database_url, str) or not database_url.strip():
        raise RuntimeError(error_message)

    normalized_url = _normalize_database_url(database_url.strip())
    try:
        parsed_url = make_url(normalized_url)
    except (ArgumentError, TypeError, ValueError):
        raise RuntimeError(error_message) from None

    if (
        parsed_url.get_backend_name() != "postgresql"
        or parsed_url.drivername != "postgresql+psycopg"
        or not parsed_url.host
        or not parsed_url.database
    ):
        raise RuntimeError(error_message)

    sslmode = parsed_url.query.get("sslmode")
    sslrootcert = parsed_url.query.get("sslrootcert")
    ssl_error_message = (
        f"{setting_name} must use sslmode=verify-full with a readable "
        "sslrootcert file in production."
    )
    if (
        not isinstance(sslmode, str)
        or sslmode.casefold() != "verify-full"
        or not isinstance(sslrootcert, str)
        or not sslrootcert.strip()
    ):
        raise RuntimeError(ssl_error_message)

    try:
        ca_path = Path(sslrootcert.strip()).expanduser()
        if not ca_path.is_file() or not os.access(ca_path, os.R_OK):
            raise RuntimeError(ssl_error_message)
        ssl.create_default_context(cafile=str(ca_path))
    except (OSError, ssl.SSLError, ValueError):
        raise RuntimeError(ssl_error_message) from None

    return normalized_url, parsed_url


def _validate_production_database_config(
    database_url: object,
    sqlalchemy_database_uri: object,
) -> str:
    normalized_database_url, parsed_database_url = (
        _parse_production_database_url(database_url, "DATABASE_URL")
    )
    _, parsed_sqlalchemy_uri = (
        _parse_production_database_url(
            sqlalchemy_database_uri,
            "SQLALCHEMY_DATABASE_URI",
        )
    )
    if parsed_database_url != parsed_sqlalchemy_uri:
        raise RuntimeError(
            "SQLALCHEMY_DATABASE_URI must match DATABASE_URL in production."
        )

    return normalized_database_url


def _is_transaction_pooler_url(database_url: object) -> bool:
    if not isinstance(database_url, str):
        return False

    try:
        parsed_url = make_url(database_url)
        # Supabase transaction-pooler endpoints use port 6543.
        return (
            parsed_url.get_backend_name() == "postgresql"
            and parsed_url.port == 6543
        )
    except (ArgumentError, TypeError, ValueError):
        return False


def _database_engine_options(
    database_url: object,
    engine_options: object,
) -> dict[str, object]:
    if not isinstance(engine_options, dict):
        raise RuntimeError("SQLALCHEMY_ENGINE_OPTIONS must be a mapping.")

    options = dict(engine_options)
    configured_connect_args = options.get("connect_args", {})
    if not isinstance(configured_connect_args, dict):
        raise RuntimeError("SQLAlchemy connect_args must be a mapping.")

    connect_args = dict(configured_connect_args)
    if _is_transaction_pooler_url(database_url):
        connect_args["prepare_threshold"] = None
    elif connect_args.get("prepare_threshold") is None:
        connect_args.pop("prepare_threshold", None)

    if connect_args:
        options["connect_args"] = connect_args
    else:
        options.pop("connect_args", None)

    return options


def _validate_production_redis_url(storage_uri: object) -> str:
    error_message = (
        "Configure a persistent RATELIMIT_STORAGE_URI with a shared "
        "rediss:// Redis-compatible URL for production."
    )
    if not isinstance(storage_uri, str) or not storage_uri.strip():
        raise RuntimeError(error_message)

    try:
        parsed_uri = urlsplit(storage_uri.strip())
        hostname = parsed_uri.hostname
        port = parsed_uri.port
    except ValueError:
        raise RuntimeError(error_message) from None

    if (
        parsed_uri.scheme != "rediss"
        or not hostname
        or parsed_uri.fragment
        or (port is not None and not 1 <= port <= 65535)
        or (
            parsed_uri.path not in {"", "/"}
            and (
                not parsed_uri.path.startswith("/")
                or not parsed_uri.path[1:].isdigit()
            )
        )
    ):
        raise RuntimeError(error_message)

    normalized_hostname = hostname.rstrip(".").casefold()
    if normalized_hostname == "localhost" or normalized_hostname.endswith(
        ".localhost"
    ):
        raise RuntimeError(error_message)

    try:
        address = ip_address(normalized_hostname)
    except ValueError:
        address = None

    if address is not None and (
        address.is_loopback
        or address.is_unspecified
        or (
            address.ipv4_mapped is not None
            and address.ipv4_mapped.is_loopback
        )
    ):
        raise RuntimeError(error_message)

    return storage_uri.strip()


def _configured_security_dashboard_admin_ids() -> frozenset[int]:
    configured_ids = os.getenv("SECURITY_DASHBOARD_ADMIN_IDS", "")
    admin_ids: set[int] = set()

    for value in configured_ids.split(","):
        value = value.strip()
        if not value:
            continue

        try:
            user_id = int(value)
        except ValueError as error:
            raise RuntimeError(
                "SECURITY_DASHBOARD_ADMIN_IDS must contain comma-separated positive user IDs."
            ) from error

        if user_id <= 0:
            raise RuntimeError(
                "SECURITY_DASHBOARD_ADMIN_IDS must contain comma-separated positive user IDs."
            )

        admin_ids.add(user_id)

    return frozenset(admin_ids)


def _configured_trusted_proxy_count() -> int:
    value = os.getenv("TRUSTED_PROXY_COUNT", "0").strip()

    try:
        proxy_count = int(value)
    except ValueError as error:
        raise RuntimeError(
            "TRUSTED_PROXY_COUNT must be a non-negative integer."
        ) from error

    if proxy_count < 0:
        raise RuntimeError(
            "TRUSTED_PROXY_COUNT must be a non-negative integer."
        )

    return proxy_count


class Config:
    # Application security
    APP_ENV = os.getenv("APP_ENV", "development").strip().casefold()

    if APP_ENV not in {"development", "production"}:
        raise RuntimeError(
            "APP_ENV must be either development or production."
        )

    SECRET_KEY = os.getenv("SECRET_KEY")

    if not SECRET_KEY:
        raise RuntimeError(
            "Set a non-empty SECRET_KEY environment variable before starting the app."
        )

    # Database configuration: PostgreSQL in production, SQLite for local use.
    DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
    DATABASE_URL = _normalize_database_url(DATABASE_URL)

    if DATABASE_URL:
        SQLALCHEMY_DATABASE_URI = DATABASE_URL
    else:
        if APP_ENV == "production":
            raise RuntimeError(
                "Set a valid PostgreSQL DATABASE_URL in production."
            )
        SQLALCHEMY_DATABASE_URI = "sqlite:///secure_login.db"

    if APP_ENV == "production":
        DATABASE_URL = _validate_production_database_config(
            DATABASE_URL,
            SQLALCHEMY_DATABASE_URI,
        )
        SQLALCHEMY_DATABASE_URI = DATABASE_URL

    SQLALCHEMY_TRACK_MODIFICATIONS = False

    SQLALCHEMY_ENGINE_OPTIONS = _database_engine_options(
        SQLALCHEMY_DATABASE_URI,
        {"pool_pre_ping": True},
    )

    # Rate limiting uses memory locally and an explicitly configured shared
    # Redis-compatible backend in production.
    RATELIMIT_STORAGE_URI = os.getenv(
        "RATELIMIT_STORAGE_URI",
        "memory://" if APP_ENV == "development" else "",
    ).strip()
    if APP_ENV == "production":
        RATELIMIT_STORAGE_URI = _validate_production_redis_url(
            RATELIMIT_STORAGE_URI
        )

    RATELIMIT_IN_MEMORY_FALLBACK_ENABLED = False
    RATELIMIT_SWALLOW_ERRORS = False

    FLASK_DEBUG = (
        os.getenv("FLASK_DEBUG", "false").strip().casefold() == "true"
    )

    # Account lockout
    # Lock the account after three consecutive failed password attempts.
    LOGIN_MAX_FAILED_ATTEMPTS = 3
    LOGIN_LOCKOUT_DURATION_SECONDS = 300

    # Session security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    SESSION_COOKIE_SECURE = (
        os.getenv(
            "SESSION_COOKIE_SECURE",
            "true" if APP_ENV == "production" else "false",
        )
        .strip()
        .casefold()
        == "true"
    )

    if APP_ENV == "production" and not SESSION_COOKIE_SECURE:
        raise RuntimeError(
            "SESSION_COOKIE_SECURE must be true when APP_ENV is production."
        )

    TRUSTED_PROXY_COUNT = _configured_trusted_proxy_count()

    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    SESSION_REFRESH_EACH_REQUEST = False
    SESSION_IDLE_TIMEOUT_SECONDS = 15 * 60
    SESSION_MAX_AGE_SECONDS = 8 * 60 * 60

    # The mock-only simulator is opt-in and additionally restricted to loopback.
    BRUTE_FORCE_SIMULATOR_ENABLED = (
        os.getenv("BRUTE_FORCE_SIMULATOR_ENABLED", "false")
        .strip()
        .casefold()
        == "true"
    )

    SECURITY_DASHBOARD_ADMIN_IDS = (
        _configured_security_dashboard_admin_ids()
    )

    # Demo administrator provisioning is opt-in and limited to development.
    DEMO_ADMIN_ENABLED = (
        os.getenv(
            "DEMO_ADMIN_ENABLED",
            "false",
        )
        .strip()
        .casefold()
        == "true"
    )

    DEMO_ADMIN_USERNAME = (
        os.getenv("DEMO_ADMIN_USERNAME", "admin").strip().casefold()
    )

    DEMO_ADMIN_EMAIL = (
        os.getenv(
            "DEMO_ADMIN_EMAIL",
            "admin@securecore.local",
        ).strip().casefold()
    )

    DEMO_ADMIN_PASSWORD = os.getenv("DEMO_ADMIN_PASSWORD", "")

    if APP_ENV == "production" and DEMO_ADMIN_ENABLED:
        raise RuntimeError(
            "DEMO_ADMIN_ENABLED must be false in production."
        )

    MFA_ENCRYPTION_KEY = os.getenv("MFA_ENCRYPTION_KEY", "").strip()

    # CSRF protection
    WTF_CSRF_ENABLED = True
