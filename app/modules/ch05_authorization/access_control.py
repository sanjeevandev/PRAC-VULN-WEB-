"""Chapter 05 (05-authorization/README.md): Broken Access Control endpoints.

- Mode A (vulnerable): Checks authentication only, omitting server-side admin role verification.
- Mode B (secure): Enforces role == 'admin' server-side, returning 403 for non-admins.
"""

from flask import Blueprint, flash, jsonify, redirect, render_template, session, url_for
from app.db import get_active_mode, get_db

access_control_bp = Blueprint("ch05_access_control", __name__)


def _get_current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    db = get_db()
    return db.execute(
        "SELECT id, username, email, full_name, role FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()


@access_control_bp.route("/api/admin/metrics", methods=["GET"])
def api_admin_metrics():
    user = _get_current_user()
    if not user:
        return jsonify({"error": "authentication_required"}), 401

    mode = get_active_mode()
    if mode == "secure" and user["role"] != "admin":
        return jsonify({"error": "forbidden", "mode": mode}), 403

    db = get_db()
    metrics = {
        "total_users": db.execute("SELECT COUNT(*) FROM users").fetchone()[0],
        "total_orders": db.execute("SELECT COUNT(*) FROM orders").fetchone()[0],
        "total_revenue": float(
            db.execute("SELECT COALESCE(SUM(total_amount), 0) FROM orders").fetchone()[0]
        ),
        "total_messages": db.execute("SELECT COUNT(*) FROM contact_messages").fetchone()[0],
    }
    return jsonify({"mode": mode, "metrics": metrics})


@access_control_bp.route("/admin/reports", methods=["GET"])
def page_admin_reports():
    user = _get_current_user()
    if not user:
        flash("Please sign in to access reports.", "info")
        return redirect(url_for("auth.login"))

    mode = get_active_mode()
    if mode == "secure" and user["role"] != "admin":
        return render_template("404.html"), 403

    db = get_db()
    metrics = {
        "total_users": db.execute("SELECT COUNT(*) FROM users").fetchone()[0],
        "total_orders": db.execute("SELECT COUNT(*) FROM orders").fetchone()[0],
        "total_revenue": float(
            db.execute("SELECT COALESCE(SUM(total_amount), 0) FROM orders").fetchone()[0]
        ),
        "total_messages": db.execute("SELECT COUNT(*) FROM contact_messages").fetchone()[0],
    }
    users = db.execute(
        "SELECT id, username, email, role FROM users ORDER BY id ASC"
    ).fetchall()
    return render_template("admin_reports.html", metrics=metrics, users=users)
