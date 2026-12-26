"""Chapter 16 (16-api-security/README.md): API Security module.

Independently testable endpoints demonstrating:
- BOLA (Broken Object-Level Authorization): GET /api/v1/users/<id>
- Excessive Data Exposure: GET /api/v1/users/<id>
- Mass Assignment: PATCH /api/v1/users/<id>
- BFLA (Broken Function-Level Authorization): GET /api/v1/admin/users
"""

from flask import Blueprint, jsonify, request, session

from app.db import get_active_mode, get_db
from app.modules.base import ChapterModule

api_sec_bp = Blueprint("ch16_api_security", __name__)

_SAFE_PROFILE_FIELDS = ("full_name", "phone", "shipping_address")


def _current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    db = get_db()
    return db.execute(
        "SELECT id, username, email, full_name, role, department, phone, shipping_address "
        "FROM users WHERE id = ?",
        (uid,),
    ).fetchone()


@api_sec_bp.route("/api/v1/users/<int:user_id>", methods=["GET"])
def api_v1_get_user(user_id: int):
    actor = _current_user()
    if not actor:
        return jsonify({"error": "authentication_required"}), 401

    mode = get_active_mode()
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not target:
        return jsonify({"error": "not_found"}), 404

    if mode == "secure":
        if target["id"] != actor["id"] and actor["role"] != "admin":
            return jsonify({"error": "forbidden", "mode": mode}), 403
        # Minimal DTO projection (no password_plain or internal fields)
        return jsonify(
            {
                "mode": mode,
                "user": {
                    "id": target["id"],
                    "username": target["username"],
                    "full_name": target["full_name"],
                    "role": target["role"],
                },
            }
        )

    # Mode A: BOLA (no owner check) + Excessive Data Exposure (leaks synthetic fields)
    return jsonify(
        {
            "mode": mode,
            "user": {
                "id": target["id"],
                "username": target["username"],
                "email": target["email"],
                "full_name": target["full_name"],
                "role": target["role"],
                "department": target["department"],
                "phone": target["phone"],
                "shipping_address": target["shipping_address"],
                "password_plain": target["password_plain"],
                "created_at": target["created_at"],
            },
        }
    )


@api_sec_bp.route("/api/v1/users/<int:user_id>", methods=["PATCH"])
def api_v1_patch_user(user_id: int):
    actor = _current_user()
    if not actor:
        return jsonify({"error": "authentication_required"}), 401

    mode = get_active_mode()
    payload = request.get_json(silent=True) or {}
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not target:
        return jsonify({"error": "not_found"}), 404

    if mode == "secure":
        if target["id"] != actor["id"] and actor["role"] != "admin":
            return jsonify({"error": "forbidden", "mode": mode}), 403
        updates = {k: str(payload[k]).strip() for k in _SAFE_PROFILE_FIELDS if k in payload}
        ignored = sorted(k for k in payload.keys() if k not in _SAFE_PROFILE_FIELDS)
        if updates:
            set_clause = ", ".join(f"{col} = ?" for col in updates.keys())
            db.execute(
                f"UPDATE users SET {set_clause} WHERE id = ?",
                (*updates.values(), user_id),
            )
            db.commit()
        updated = db.execute(
            "SELECT id, username, full_name, role, phone, shipping_address FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        return jsonify(
            {
                "status": "updated",
                "mode": mode,
                "ignored_fields": ignored,
                "user": dict(updated),
            }
        )

    # Mode A: Mass assignment allows modifying role / department directly
    allow_mode_a = ("full_name", "phone", "shipping_address", "role", "department")
    updates = {k: str(payload[k]).strip() for k in allow_mode_a if k in payload}
    if updates:
        set_clause = ", ".join(f"{col} = ?" for col in updates.keys())
        db.execute(
            f"UPDATE users SET {set_clause} WHERE id = ?",
            (*updates.values(), user_id),
        )
        db.commit()
    updated = db.execute(
        "SELECT id, username, full_name, role, department, phone, shipping_address FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    return jsonify({"status": "updated", "mode": mode, "user": dict(updated)})


@api_sec_bp.route("/api/v1/admin/users", methods=["GET"])
def api_v1_admin_users():
    actor = _current_user()
    if not actor:
        return jsonify({"error": "authentication_required"}), 401

    mode = get_active_mode()
    if mode == "secure" and actor["role"] != "admin":
        return jsonify({"error": "forbidden", "mode": mode}), 403

    db = get_db()
    rows = db.execute(
        "SELECT id, username, email, full_name, role FROM users ORDER BY id ASC"
    ).fetchall()
    return jsonify({"mode": mode, "count": len(rows), "users": [dict(r) for r in rows]})


MODULE = ChapterModule(
    chapter_id="16-api-security",
    title="API Security (BOLA, BFLA, Mass Assignment, Exposure)",
    blueprint=api_sec_bp,
)
