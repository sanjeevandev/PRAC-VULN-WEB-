"""Chapter 03 (03-authentication/README.md): Authentication weaknesses module.

Controlled password-reset workflow using synthetic accounts in SQLite:
- Mode A (vulnerable):
  * User enumeration via distinct responses for existing vs unknown email.
  * Predictable, non-expiring, reusable reset token (RESET-<user_id>-2026).
- Mode B (secure):
  * Generic response regardless of whether the email exists.
  * Cryptographically random, SHA-256-hashed, single-use, 15-minute expiring tokens.
"""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from flask import Blueprint, jsonify, request
from werkzeug.security import generate_password_hash

from app.db import get_active_mode, get_db
from app.modules.base import ChapterModule

auth_weak_bp = Blueprint("ch03_authentication", __name__)


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def issue_secure_reset_token(user_id: int, ttl_minutes: int = 15) -> str:
    """Create and persist a hashed random single-use reset token (returns raw token for lab tests)."""
    raw_token = secrets.token_urlsafe(32)
    db = get_db()
    now = _now_utc()
    db.execute(
        """
        INSERT INTO password_resets (user_id, token_value, is_hashed, expires_at, used, created_at)
        VALUES (?, ?, 1, ?, 0, ?)
        """,
        (user_id, _hash_token(raw_token), _fmt(now + timedelta(minutes=ttl_minutes)), _fmt(now)),
    )
    db.commit()
    return raw_token


@auth_weak_bp.route("/api/auth/reset-request", methods=["POST"])
def reset_request():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email", "")).strip().lower()
    mode = get_active_mode()
    if not email:
        return jsonify({"error": "missing_email", "mode": mode}), 400

    db = get_db()
    user = db.execute("SELECT id, email FROM users WHERE email = ?", (email,)).fetchone()

    if mode == "secure":
        if user:
            issue_secure_reset_token(user["id"], ttl_minutes=15)
        return jsonify(
            {
                "status": "if_account_exists",
                "message": "If an account exists for that email, a reset link has been prepared.",
                "mode": mode,
            }
        )

    # Mode A: user enumeration + predictable non-expiring reusable token
    if not user:
        return jsonify({"error": "user_not_found", "mode": mode}), 404

    predictable_token = f"RESET-{user['id']}-2026"
    now = _now_utc()
    db.execute(
        """
        INSERT INTO password_resets (user_id, token_value, is_hashed, expires_at, used, created_at)
        VALUES (?, ?, 0, ?, 0, ?)
        """,
        (user["id"], predictable_token, _fmt(now + timedelta(days=3650)), _fmt(now)),
    )
    db.commit()
    return jsonify(
        {
            "status": "reset_token_created",
            "mode": mode,
            "user_id": user["id"],
            "reset_token": predictable_token,
        }
    )


@auth_weak_bp.route("/api/auth/reset-confirm", methods=["POST"])
def reset_confirm():
    payload = request.get_json(silent=True) or {}
    token = str(payload.get("token", "")).strip()
    new_password = str(payload.get("new_password", ""))
    mode = get_active_mode()

    if not token or not new_password:
        return jsonify({"error": "missing_fields", "mode": mode}), 400

    db = get_db()
    if mode == "secure":
        if len(new_password) < 8:
            return jsonify({"error": "password_too_short", "mode": mode}), 400
        token_hash = _hash_token(token)
        row = db.execute(
            "SELECT * FROM password_resets WHERE token_value = ? AND is_hashed = 1 ORDER BY id DESC LIMIT 1",
            (token_hash,),
        ).fetchone()
        if not row or row["used"]:
            return jsonify({"error": "invalid_or_used_token", "mode": mode}), 400
        if row["expires_at"] < _fmt(_now_utc()):
            return jsonify({"error": "token_expired", "mode": mode}), 400

        pw_hash = generate_password_hash(new_password)
        db.execute(
            "UPDATE users SET password_hash = ?, password_plain = ? WHERE id = ?",
            (pw_hash, new_password, row["user_id"]),
        )
        db.execute("UPDATE password_resets SET used = 1 WHERE id = ?", (row["id"],))
        db.commit()
        return jsonify({"status": "password_updated", "mode": mode})

    # Mode A: accepts predictable reusable non-expiring token
    row = db.execute(
        "SELECT * FROM password_resets WHERE token_value = ? AND is_hashed = 0 ORDER BY id DESC LIMIT 1",
        (token,),
    ).fetchone()
    if not row:
        return jsonify({"error": "invalid_token", "mode": mode}), 400

    pw_hash = generate_password_hash(new_password)
    db.execute(
        "UPDATE users SET password_hash = ?, password_plain = ? WHERE id = ?",
        (pw_hash, new_password, row["user_id"]),
    )
    db.commit()
    return jsonify({"status": "password_updated", "mode": mode})


MODULE = ChapterModule(
    chapter_id="03-authentication",
    title="Authentication Weaknesses",
    blueprint=auth_weak_bp,
)
