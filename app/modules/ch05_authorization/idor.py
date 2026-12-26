"""Chapter 05 (05-authorization/README.md): Insecure Direct Object Reference (IDOR) endpoints.

Uses existing synthetic customer orders:
- Mode A (vulnerable): Any authenticated user can fetch any order by ID.
- Mode B (secure): Enforces owner-or-admin authorization, returning 403 otherwise.
"""

from flask import Blueprint, flash, jsonify, redirect, render_template, session, url_for
from app.db import get_active_mode, get_db

idor_bp = Blueprint("ch05_idor", __name__)


def _get_current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    db = get_db()
    return db.execute(
        "SELECT id, username, email, full_name, role FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()


@idor_bp.route("/api/orders/<int:order_id>", methods=["GET"])
def api_order_detail(order_id: int):
    user = _get_current_user()
    if not user:
        return jsonify({"error": "authentication_required"}), 401

    db = get_db()
    order = db.execute(
        "SELECT id, order_ref, user_id, total_amount, status, shipping_address, created_at "
        "FROM orders WHERE id = ?",
        (order_id,),
    ).fetchone()
    if not order:
        return jsonify({"error": "not_found"}), 404

    mode = get_active_mode()
    if mode == "secure" and order["user_id"] != user["id"] and user["role"] != "admin":
        return jsonify({"error": "forbidden", "mode": mode}), 403

    items = db.execute(
        "SELECT product_id, product_name, unit_price, quantity FROM order_items WHERE order_id = ?",
        (order_id,),
    ).fetchall()
    return jsonify(
        {
            "mode": mode,
            "order": dict(order),
            "items": [dict(i) for i in items],
        }
    )


@idor_bp.route("/orders/<int:order_id>", methods=["GET"])
def page_order_detail(order_id: int):
    user = _get_current_user()
    if not user:
        flash("Please sign in to view order details.", "info")
        return redirect(url_for("auth.login"))

    db = get_db()
    order = db.execute(
        "SELECT id, order_ref, user_id, total_amount, status, shipping_address, created_at "
        "FROM orders WHERE id = ?",
        (order_id,),
    ).fetchone()
    if not order:
        return render_template("404.html"), 404

    mode = get_active_mode()
    if mode == "secure" and order["user_id"] != user["id"] and user["role"] != "admin":
        return render_template("404.html"), 403

    items = db.execute(
        "SELECT product_id, product_name, unit_price, quantity FROM order_items WHERE order_id = ?",
        (order_id,),
    ).fetchall()
    return render_template("order_detail.html", order=order, items=items)
