"""Admin dashboard, user management, orders overview, and contact messages."""

from flask import Blueprint, flash, redirect, render_template, session, url_for
from app.db import get_db

admin_bp = Blueprint("admin", __name__)


def _current_admin():
    user_id = session.get("user_id")
    if not user_id:
        return None
    db = get_db()
    user = db.execute(
        "SELECT id, username, email, full_name, role FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    if user and user["role"] == "admin":
        return user
    return None


@admin_bp.route("/admin")
def admin_dashboard():
    if not _current_admin():
        flash("Administrator access required.", "error")
        return redirect(url_for("auth.login"))

    db = get_db()
    stats = {
        "users": db.execute("SELECT COUNT(*) FROM users").fetchone()[0],
        "products": db.execute("SELECT COUNT(*) FROM products").fetchone()[0],
        "orders": db.execute("SELECT COUNT(*) FROM orders").fetchone()[0],
        "messages": db.execute("SELECT COUNT(*) FROM contact_messages").fetchone()[0],
        "revenue": db.execute("SELECT COALESCE(SUM(total_amount), 0) FROM orders").fetchone()[0],
    }
    users = db.execute(
        "SELECT id, username, email, full_name, role, created_at FROM users ORDER BY id ASC"
    ).fetchall()
    orders = db.execute(
        "SELECT o.*, u.email FROM orders o JOIN users u ON u.id = o.user_id ORDER BY o.id DESC"
    ).fetchall()
    messages = db.execute(
        "SELECT * FROM contact_messages ORDER BY id DESC"
    ).fetchall()
    return render_template(
        "admin.html",
        stats=stats,
        users=users,
        orders=orders,
        messages=messages,
    )
