"""REST API endpoints for Northstar Supply Co."""

from datetime import datetime, timezone
from flask import Blueprint, current_app, jsonify, request, session
from werkzeug.security import generate_password_hash

from app.db import (
    get_active_chapter,
    get_active_mode,
    get_db,
    reset_database,
    set_active_chapter,
    set_active_mode,
)
from app.registry import (
    export_registry,
    get_chapter_entries,
    get_registry_summary,
    is_valid_chapter,
)
from app.queries import (
    ALLOWED_CATEGORIES,
    filter_products_by_category,
    lookup_order_by_ref,
    search_products,
)
from app.services.auth_service import authenticate_user

api_bp = Blueprint("api", __name__)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _row_to_dict(row):
    return dict(row) if row is not None else None


@api_bp.route("/health", methods=["GET"])
def health():
    return jsonify(
        {
            "status": "ok",
            "app": "Northstar Supply Co.",
            "mode": get_active_mode(),
        }
    )


@api_bp.route("/categories", methods=["GET"])
def categories():
    return jsonify({"categories": list(ALLOWED_CATEGORIES)})


@api_bp.route("/products", methods=["GET"])
def list_products():
    category = request.args.get("category", "").strip()
    mode = get_active_mode()
    rows, db_error = filter_products_by_category(category, mode)
    if db_error:
        return jsonify({"error": "database_error", "detail": db_error, "mode": mode}), 500
    return jsonify(
        {
            "mode": mode,
            "count": len(rows),
            "products": [_row_to_dict(r) for r in rows],
        }
    )


@api_bp.route("/products/<int:product_id>", methods=["GET"])
def get_product(product_id: int):
    db = get_db()
    row = db.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if not row:
        return jsonify({"error": "not_found"}), 404
    return jsonify({"product": _row_to_dict(row)})


@api_bp.route("/products/search", methods=["GET"])
def api_search_products():
    q = request.args.get("q", "").strip()
    mode = get_active_mode()
    if not q:
        return jsonify({"mode": mode, "query": "", "count": 0, "products": []})

    rows, db_error = search_products(q, mode)
    if db_error:
        return jsonify({"error": "database_error", "detail": db_error, "mode": mode}), 500
    return jsonify(
        {
            "mode": mode,
            "query": q,
            "count": len(rows),
            "products": [_row_to_dict(r) for r in rows],
        }
    )


@api_bp.route("/orders/lookup", methods=["GET"])
def api_order_lookup():
    ref = request.args.get("ref", "").strip()
    mode = get_active_mode()
    if not ref:
        return jsonify({"error": "missing_ref"}), 400
    rows, db_error = lookup_order_by_ref(ref, mode)
    if db_error:
        return jsonify({"error": "database_error", "detail": db_error, "mode": mode}), 500
    return jsonify(
        {
            "mode": mode,
            "ref": ref,
            "count": len(rows),
            "orders": [_row_to_dict(r) for r in rows],
        }
    )


@api_bp.route("/auth/login", methods=["POST"])
def api_login():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email", "")).strip()
    password = str(payload.get("password", ""))
    mode = get_active_mode()

    user, db_error = authenticate_user(email, password, mode)
    if db_error:
        return jsonify({"error": "database_error", "detail": db_error, "mode": mode}), 500
    if not user:
        return jsonify({"error": "invalid_credentials", "mode": mode}), 401

    session.pop("csrf_token", None)
    session["user_id"] = user["id"]
    return jsonify(
        {
            "status": "authenticated",
            "mode": mode,
            "user": {
                "id": user["id"],
                "username": user["username"],
                "email": user["email"],
                "full_name": user["full_name"],
                "role": user["role"],
            },
        }
    )


@api_bp.route("/auth/register", methods=["POST"])
def api_register():
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", "")).strip().lower()
    email = str(payload.get("email", "")).strip().lower()
    full_name = str(payload.get("full_name", "")).strip()
    password = str(payload.get("password", ""))
    if not (username and email and full_name and password):
        return jsonify({"error": "missing_fields"}), 400

    db = get_db()
    existing = db.execute(
        "SELECT id FROM users WHERE email = ? OR username = ?",
        (email, username),
    ).fetchone()
    if existing:
        return jsonify({"error": "already_exists"}), 409

    pw_hash = generate_password_hash(password)
    cur = db.execute(
        """
        INSERT INTO users
        (username, email, full_name, role, department, phone, shipping_address,
         password_plain, password_hash, created_at)
        VALUES (?, ?, ?, 'customer', 'Customer', '', '', ?, ?, ?)
        """,
        (username, email, full_name, password, pw_hash, _now_iso()),
    )
    db.commit()
    return (
        jsonify(
            {
                "status": "created",
                "user": {
                    "id": cur.lastrowid,
                    "username": username,
                    "email": email,
                    "full_name": full_name,
                    "role": "customer",
                },
            }
        ),
        201,
    )


@api_bp.route("/auth/me", methods=["GET"])
def api_me():
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"authenticated": False}), 401
    db = get_db()
    user = db.execute(
        "SELECT id, username, email, full_name, role, department, phone, shipping_address "
        "FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    if not user:
        return jsonify({"authenticated": False}), 401
    return jsonify({"authenticated": True, "user": _row_to_dict(user)})


@api_bp.route("/lab/mode", methods=["GET", "POST"])
def api_lab_mode():
    if request.method == "POST":
        payload = request.get_json(silent=True) or {}
        target = str(payload.get("mode", "")).strip().lower()
        if target not in ("vulnerable", "secure"):
            return jsonify({"error": "mode must be 'vulnerable' or 'secure'"}), 400
        set_active_mode(target)
    return jsonify({"mode": get_active_mode()})


@api_bp.route("/lab/reset", methods=["POST"])
def api_lab_reset():
    reset_database(current_app)
    return jsonify({"status": "reset", "mode": get_active_mode()})


@api_bp.route("/lab/registry", methods=["GET"])
def api_lab_registry():
    return jsonify(
        {
            "active_chapter": get_active_chapter(),
            "mode": get_active_mode(),
            "summary": get_registry_summary(),
            "entries": export_registry(),
        }
    )


@api_bp.route("/lab/registry/<chapter_id>", methods=["GET"])
def api_lab_registry_chapter(chapter_id: str):
    if not is_valid_chapter(chapter_id):
        return jsonify({"error": "unknown_chapter", "chapter_id": chapter_id}), 404
    entries = [e.to_dict() for e in get_chapter_entries(chapter_id)]
    return jsonify(
        {
            "chapter_id": chapter_id,
            "is_active_chapter": get_active_chapter() == chapter_id,
            "entries": entries,
        }
    )


@api_bp.route("/lab/chapter", methods=["GET", "POST"])
def api_lab_chapter():
    if request.method == "POST":
        payload = request.get_json(silent=True) or {}
        chapter_id = str(payload.get("chapter_id", "")).strip()
        if not is_valid_chapter(chapter_id):
            return jsonify({"error": "unknown_chapter", "chapter_id": chapter_id}), 400
        set_active_chapter(chapter_id)

    active = get_active_chapter()
    return jsonify(
        {
            "active_chapter": active,
            "entries": [e.to_dict() for e in get_chapter_entries(active)],
        }
    )
