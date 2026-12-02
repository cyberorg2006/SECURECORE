import re


def password_policy_error(password: str) -> str | None:
    if len(password) < 12 or len(password) > 128:
        return "Password must be between 12 and 128 characters."

    if not (
        re.search(r"[a-z]", password)
        and re.search(r"[A-Z]", password)
        and re.search(r"[0-9]", password)
        and re.search(r"[^A-Za-z0-9]", password)
    ):
        return "Use uppercase and lowercase letters, a number, and a symbol."

    return None
