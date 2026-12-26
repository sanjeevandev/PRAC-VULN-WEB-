"""Shared authentication service layer (decouples chapter modules from route modules)."""

import sqlite3
from werkzeug.security import check_password_hash
from app.db import get_db


def authenticate_user(email: str, password: str, mode: str):
    """Verify credentials using Mode A (unparameterized) or Mode B (parameterized + hashed)."""
    db = get_db()
    if mode == "secure":
        user = db.execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            return user, None
        return None, None

    # Mode A: unparameterized query for classroom comparison
    sql = (
        "SELECT * FROM users "
        f"WHERE email = '{email}' AND password_plain = '{password}' LIMIT 1"
    )
    try:
        user = db.execute(sql).fetchone()
        return user, None
    except sqlite3.Error as exc:
        return None, str(exc)
