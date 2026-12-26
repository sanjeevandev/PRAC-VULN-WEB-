"""Shopping cart, checkout simulation, order lookup, and sample files routes."""

import os
import random
from datetime import datetime, timezone
from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.utils import secure_filename

from app.db import get_active_mode, get_db
from app.modules.ch10_file_handling.upload import save_validated_upload
from app.queries import lookup_order_by_ref

shop_bp = Blueprint("shop", __name__)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _require_user():
    return session.get("user_id")


@shop_bp.route("/cart")
def cart():
    user_id = _require_user()
    if not user_id:
        flash("Please sign in to view your shopping cart.", "info")
        return redirect(url_for("auth.login"))

    db = get_db()
    items = db.execute(
        """
        SELECT c.id AS cart_id, c.quantity, p.id AS product_id, p.name, p.category,
               p.price, p.image_key, (c.quantity * p.price) AS subtotal
        FROM cart_items c
        JOIN products p ON p.id = c.product_id
        WHERE c.user_id = ?
        ORDER BY c.id ASC
        """,
        (user_id,),
    ).fetchall()
    total = sum(row["subtotal"] for row in items)
    return render_template("cart.html", items=items, total=total)


@shop_bp.route("/cart/add", methods=["POST"])
def cart_add():
    user_id = _require_user()
    if not user_id:
        flash("Please sign in to add items to your cart.", "info")
        return redirect(url_for("auth.login"))

    product_id = request.form.get("product_id", type=int)
    quantity = request.form.get("quantity", default=1, type=int)
    if not product_id or quantity < 1:
        flash("Invalid product or quantity.", "error")
        return redirect(url_for("main.products"))

    db = get_db()
    existing = db.execute(
        "SELECT id, quantity FROM cart_items WHERE user_id = ? AND product_id = ?",
        (user_id, product_id),
    ).fetchone()
    if existing:
        db.execute(
            "UPDATE cart_items SET quantity = ? WHERE id = ?",
            (existing["quantity"] + quantity, existing["id"]),
        )
    else:
        db.execute(
            "INSERT INTO cart_items (user_id, product_id, quantity) VALUES (?, ?, ?)",
            (user_id, product_id, quantity),
        )
    db.commit()
    flash("Item added to your cart.", "success")
    return redirect(url_for("shop.cart"))


@shop_bp.route("/cart/update", methods=["POST"])
def cart_update():
    user_id = _require_user()
    if not user_id:
        return redirect(url_for("auth.login"))

    cart_id = request.form.get("cart_id", type=int)
    quantity = request.form.get("quantity", default=1, type=int)
    db = get_db()
    if quantity <= 0:
        db.execute(
            "DELETE FROM cart_items WHERE id = ? AND user_id = ?",
            (cart_id, user_id),
        )
    else:
        db.execute(
            "UPDATE cart_items SET quantity = ? WHERE id = ? AND user_id = ?",
            (quantity, cart_id, user_id),
        )
    db.commit()
    return redirect(url_for("shop.cart"))


@shop_bp.route("/cart/remove", methods=["POST"])
def cart_remove():
    user_id = _require_user()
    if not user_id:
        return redirect(url_for("auth.login"))

    cart_id = request.form.get("cart_id", type=int)
    db = get_db()
    db.execute(
        "DELETE FROM cart_items WHERE id = ? AND user_id = ?",
        (cart_id, user_id),
    )
    db.commit()
    flash("Item removed from cart.", "info")
    return redirect(url_for("shop.cart"))


@shop_bp.route("/checkout", methods=["GET", "POST"])
def checkout():
    user_id = _require_user()
    if not user_id:
        return redirect(url_for("auth.login"))

    db = get_db()
    items = db.execute(
        """
        SELECT c.id AS cart_id, c.quantity, p.id AS product_id, p.name, p.price,
               (c.quantity * p.price) AS subtotal
        FROM cart_items c
        JOIN products p ON p.id = c.product_id
        WHERE c.user_id = ?
        """,
        (user_id,),
    ).fetchall()
    if not items:
        flash("Your cart is empty.", "info")
        return redirect(url_for("main.products"))

    total = sum(row["subtotal"] for row in items)
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    if request.method == "POST":
        shipping_address = request.form.get("shipping_address", "").strip()
        if not shipping_address:
            flash("Please provide a shipping address.", "error")
            return render_template("checkout.html", items=items, total=total, user=user)

        order_ref = f"NS-2026-{random.randint(2000, 9999)}"
        cur = db.execute(
            """
            INSERT INTO orders (order_ref, user_id, total_amount, status, shipping_address, created_at)
            VALUES (?, ?, ?, 'Confirmed', ?, ?)
            """,
            (order_ref, user_id, total, shipping_address, _now_iso()),
        )
        order_id = cur.lastrowid
        for item in items:
            db.execute(
                """
                INSERT INTO order_items (order_id, product_id, product_name, unit_price, quantity)
                VALUES (?, ?, ?, ?, ?)
                """,
                (order_id, item["product_id"], item["name"], item["price"], item["quantity"]),
            )
        db.execute("DELETE FROM cart_items WHERE user_id = ?", (user_id,))
        db.commit()
        flash(f"Order {order_ref} confirmed! (Simulated checkout)", "success")
        return redirect(url_for("auth.dashboard"))

    return render_template("checkout.html", items=items, total=total, user=user)


@shop_bp.route("/orders/lookup")
def order_lookup():
    ref = request.args.get("ref", "").strip()
    mode = get_active_mode()
    orders = []
    db_error = None
    if ref:
        orders, db_error = lookup_order_by_ref(ref, mode)
    return render_template(
        "order_lookup.html",
        ref=ref,
        orders=orders,
        db_error=db_error,
    )


@shop_bp.route("/files", methods=["GET", "POST"])
def files():
    db = get_db()
    if request.method == "POST":
        uploaded = request.files.get("file")
        title = request.form.get("title", "").strip()
        mode = get_active_mode()
        result, status = save_validated_upload(
            uploaded, current_app.config["UPLOAD_FOLDER"], mode
        )
        if status != 201:
            flash(f"Upload rejected: {result.get('error', 'invalid_file')}.", "error")
            file_rows = db.execute("SELECT * FROM files ORDER BY id DESC").fetchall()
            return render_template("files.html", files=file_rows), status

        stored_name = result["stored_name"]
        size_bytes = result["size_bytes"]
        size_label = f"{max(1, size_bytes // 1024)} KB" if size_bytes >= 1024 else f"{size_bytes} B"

        db.execute(
            """
            INSERT OR REPLACE INTO files (filename, title, category, file_size, uploaded_by, created_at)
            VALUES (?, ?, 'Upload', ?, ?, ?)
            """,
            (stored_name, title or result["original_name"], size_label, session.get("user_id") or "guest", _now_iso()),
        )
        db.commit()
        flash(f"Uploaded '{stored_name}' successfully.", "success")
        return redirect(url_for("shop.files"))

    file_rows = db.execute("SELECT * FROM files ORDER BY id DESC").fetchall()
    return render_template("files.html", files=file_rows)


@shop_bp.route("/files/download/<path:filename>")
def download_file(filename: str):
    # Safe allowlisted filename download for Phase 1; Phase 7 will add dedicated comparison scenarios.
    safe_name = secure_filename(filename)
    sample_dir = current_app.config["SAMPLE_FILES_FOLDER"]
    upload_dir = current_app.config["UPLOAD_FOLDER"]
    if os.path.exists(os.path.join(sample_dir, safe_name)):
        return send_from_directory(sample_dir, safe_name, as_attachment=True)
    if os.path.exists(os.path.join(upload_dir, safe_name)):
        return send_from_directory(upload_dir, safe_name, as_attachment=True)
    return render_template("404.html"), 404
