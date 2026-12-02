import getpass
import os
import re
import secrets
import sys
from pathlib import Path

from cryptography.fernet import Fernet
from sqlalchemy import or_


DATABASE_URI = "sqlite:///C:/Users/Mani/securecore_manual_test.db"
ADMIN_USERNAME = "admin"
ADMIN_EMAIL = "admin@securecore.local"

os.environ["PYTHON_DOTENV_DISABLED"] = "1"
os.environ["APP_ENV"] = "development"
os.environ["DATABASE_URL"] = DATABASE_URI
os.environ["SECRET_KEY"] = secrets.token_urlsafe(48)
os.environ["MFA_ENCRYPTION_KEY"] = Fernet.generate_key().decode("ascii")

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from app import create_app
from app.extensions import db
from app.models import User


def main() -> int:
    pin = getpass.getpass("Create 4-digit local admin PIN: ")
    confirmation = getpass.getpass("Confirm local admin PIN: ")

    if not re.fullmatch(r"[0-9]{4}", pin):
        print("The PIN must contain exactly four digits.")
        return 1

    if pin != confirmation:
        print("PINs do not match.")
        return 1

    app = None
    try:
        app = create_app(
            {
                "SQLALCHEMY_DATABASE_URI": DATABASE_URI,
                "APP_ENV": "development",
                "AUTO_CREATE_DB_SCHEMA": False,
                "TESTING": False,
                "DEMO_ADMIN_ENABLED": False,
            }
        )

        with app.app_context():
            matches = User.query.filter(
                or_(
                    User.username == ADMIN_USERNAME,
                    User.email == ADMIN_EMAIL,
                )
            ).all()
            if len(matches) != 1:
                print("Expected exactly one matching account; no changes made.")
                return 1

            user = matches[0]
            if (
                user.username != ADMIN_USERNAME
                or user.email != ADMIN_EMAIL
                or not user.is_admin
            ):
                print("The matching account is not the expected admin; no changes made.")
                return 1

            user_id = user.id
            user.set_password(pin)
            db.session.add(user)
            db.session.commit()

            db.session.expire_all()
            verified_user = db.session.get(User, user_id)
            if (
                verified_user is None
                or not verified_user.is_admin
                or not verified_user.check_password(pin)
            ):
                print("Local admin provisioning could not be verified.")
                return 1

        print("Local admin provisioning verified.")
        print(f"Username: {ADMIN_USERNAME}")
        return 0
    finally:
        pin = ""
        confirmation = ""


if __name__ == "__main__":
    raise SystemExit(main())
