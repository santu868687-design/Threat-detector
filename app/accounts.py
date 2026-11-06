import re


def validate_username(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[A-Za-z0-9_.-]{3,32}", value.strip()
    ):
        raise ValueError(
            "Username: use 3–32 letters, numbers, dots, hyphens or underscores."
        )
    return value.strip()


def validate_password(value):
    if not isinstance(value, str) or not 10 <= len(value) <= 128:
        raise ValueError("Use a password of 10–128 characters.")
    return value


def active_session_account(db, user_id, generation):
    return db.execute(
        "SELECT u.id,u.username FROM users u LEFT JOIN account_access a ON a.user_id=u.id "
        "WHERE u.id=? AND COALESCE(a.suspended,0)=0 AND COALESCE(a.generation,0)=?",
        (user_id, generation),
    ).fetchone()
