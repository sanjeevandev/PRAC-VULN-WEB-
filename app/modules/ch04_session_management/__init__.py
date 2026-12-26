"""Chapter 04 (04-session-management/README.md): Session management module.

Uses the SQLite lab_sessions table for explicit, independently testable session cookies:
- Mode A (vulnerable):
  * Accepts a caller-supplied lab_sid cookie (session fixation).
  * Sets cookie with httponly=False and samesite=None.
  * Logout clears the cookie client-side without revoking the server-side record.
- Mode B (secure):
  * Always rotates and generates a new cryptographically random lab_sid on login.
  * Sets cookie with httponly=True and samesite='Lax'.
  * Logout marks the server-side record revoked=1 so replaying the token fails (401).
"""

import secrets
from datetime import datetime, timezone
from flask import Blueprint, jsonify, make_response, request
from werkzeug.security import check_password_hash

from app.db import get_active_mode, get_db
from app.modules.base import ChapterModule

session_mgmt_bp = Blueprint("ch04_session_management", __name__)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


@session_mgmt_bp.route("/api/session/issue", methods=["POST"])
def session_issue():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", ""))
    mode = get_active_mode()

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "invalid_credentials", "mode": mode}), 401

    supplied_sid = request.cookies.get("lab_sid", "").strip()
    if mode == "secure":
        # Always rotate session ID on authentication
        if supplied_sid:
            db.execute("UPDATE lab_sessions SET revoked = 1 WHERE token = ?", (supplied_sid,))
        sid = secrets.token_urlsafe(32)
    else:
        # Mode A: keep pre-existing caller-supplied cookie if present (fixation)
        sid = supplied_sid if supplied_sid else secrets.token_urlsafe(16)

    db.execute(
        "INSERT OR REPLACE INTO lab_sessions (token, user_id, revoked, created_at) VALUES (?, ?, 0, ?)",
        (sid, user["id"], _now_iso()),
    )
    db.commit()

    resp = make_response(
        jsonify(
            {
                "status": "issued",
                "mode": mode,
                "user": {"id": user["id"], "email": user["email"], "role": user["role"]},
                "session_rotated": (mode == "secure" and supplied_sid != sid) if supplied_sid else True,
            }
        )
    )
    if mode == "secure":
        resp.set_cookie("lab_sid", sid, httponly=True, samesite="Lax", path="/")
    else:
        resp.set_cookie("lab_sid", sid, httponly=False, samesite=None, path="/")
    return resp


@session_mgmt_bp.route("/api/session/info", methods=["GET"])
def session_info():
    sid = request.cookies.get("lab_sid", "").strip()
    mode = get_active_mode()
    if not sid:
        return jsonify({"authenticated": False, "mode": mode}), 401

    db = get_db()
    row = db.execute(
        """
        SELECT s.token, s.revoked, s.created_at, u.id AS user_id, u.email, u.role
        FROM lab_sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ?
        """,
        (sid,),
    ).fetchone()
    if not row or row["revoked"]:
        return jsonify({"authenticated": False, "mode": mode}), 401

    return jsonify(
        {
            "authenticated": True,
            "mode": mode,
            "user": {"id": row["user_id"], "email": row["email"], "role": row["role"]},
        }
    )


@session_mgmt_bp.route("/api/session/logout", methods=["POST"])
def session_logout():
    sid = request.cookies.get("lab_sid", "").strip()
    mode = get_active_mode()

    if sid and mode == "secure":
        db = get_db()
        db.execute("UPDATE lab_sessions SET revoked = 1 WHERE token = ?", (sid,))
        db.commit()

    resp = make_response(jsonify({"status": "logged_out", "mode": mode}))
    resp.delete_cookie("lab_sid", path="/")
    return resp


MODULE = ChapterModule(
    chapter_id="04-session-management",
    title="Session Management Weaknesses",
    blueprint=session_mgmt_bp,
)
