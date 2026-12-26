"""Chapter 09 (CSRF): Cross-Site Request Forgery module.

Demonstrates a state-changing account email update endpoint:
- Mode A (vulnerable): No CSRF token check.
- Mode B (secure): Enforces per-session anti-CSRF token validated with
  hmac.compare_digest (form field 'csrf_token', JSON 'csrf_token', or 'X-CSRF-Token' header).
"""

import hmac
import secrets
from flask import Blueprint, flash, jsonify, redirect, render_template, request, session, url_for

from app.db import get_active_mode, get_db
from app.modules.base import ChapterModule

csrf_bp = Blueprint("ch09_csrf", __name__)


def _get_or_create_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _validate_csrf_token(provided: str | None) -> bool:
    expected = session.get("csrf_token")
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected, provided)


@csrf_bp.route("/api/csrf-token", methods=["GET"])
def api_csrf_token():
    if not session.get("user_id"):
        return jsonify({"error": "authentication_required"}), 401
    return jsonify({"csrf_token": _get_or_create_csrf_token(), "mode": get_active_mode()})


@csrf_bp.route("/account/email", methods=["GET", "POST"])
def account_email():
    user_id = session.get("user_id")
    if not user_id:
        flash("Please sign in to update your email address.", "info")
        return redirect(url_for("auth.login"))

    db = get_db()
    mode = get_active_mode()
    csrf_token = _get_or_create_csrf_token()

    if request.method == "POST":
        new_email = request.form.get("email", "").strip().lower()
        provided_token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")

        if mode == "secure" and not _validate_csrf_token(provided_token):
            flash("CSRF token missing or invalid. Request rejected.", "error")
            user = db.execute("SELECT id, email, full_name FROM users WHERE id = ?", (user_id,)).fetchone()
            return render_template("account_email.html", user=user, csrf_token=csrf_token), 403

        if not new_email or "@" not in new_email:
            flash("Please provide a valid email address.", "error")
        else:
            existing = db.execute(
                "SELECT id FROM users WHERE email = ? AND id != ?",
                (new_email, user_id),
            ).fetchone()
            if existing:
                flash("That email address is already in use.", "error")
            else:
                db.execute("UPDATE users SET email = ? WHERE id = ?", (new_email, user_id))
                db.commit()
                flash(f"Account email updated to {new_email}.", "success")
                return redirect(url_for("ch09_csrf.account_email"))

    user = db.execute("SELECT id, email, full_name FROM users WHERE id = ?", (user_id,)).fetchone()
    return render_template("account_email.html", user=user, csrf_token=csrf_token)


@csrf_bp.route("/api/account/email", methods=["POST"])
def api_account_email():
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"error": "authentication_required"}), 401

    mode = get_active_mode()
    payload = request.get_json(silent=True) or {}
    new_email = str(payload.get("email", "") or request.form.get("email", "")).strip().lower()
    provided_token = (
        payload.get("csrf_token")
        or request.form.get("csrf_token")
        or request.headers.get("X-CSRF-Token")
    )

    if mode == "secure" and not _validate_csrf_token(provided_token):
        return jsonify({"error": "invalid_csrf_token", "mode": mode}), 403

    if not new_email or "@" not in new_email:
        return jsonify({"error": "invalid_email", "mode": mode}), 400

    db = get_db()
    existing = db.execute(
        "SELECT id FROM users WHERE email = ? AND id != ?",
        (new_email, user_id),
    ).fetchone()
    if existing:
        return jsonify({"error": "email_in_use", "mode": mode}), 409

    db.execute("UPDATE users SET email = ? WHERE id = ?", (new_email, user_id))
    db.commit()
    return jsonify({"status": "updated", "email": new_email, "mode": mode})


MODULE = ChapterModule(
    chapter_id="09-csrf",
    title="Cross-Site Request Forgery",
    blueprint=csrf_bp,
)
