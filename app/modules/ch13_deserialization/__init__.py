"""Chapter 13 (13-deserialization/README.md): Insecure Deserialization (SAFE SIMULATION).

IMPORTANT: This module NEVER uses pickle, marshal, yaml.load, or eval.
It parses base64-encoded JSON cart state to demonstrate trusting unvalidated
deserialized attributes vs. strict server-side schema validation.

- Mode A (vulnerable): Deserializes base64 JSON and blindly trusts client-supplied
  privileged fields (role, is_admin, discount_percent, total_override).
- Mode B (secure): Strictly validates items=[{product_id, quantity}], ignores any
  privileged/override fields, looks up real prices in SQLite, and computes total server-side.
"""

import base64
import binascii
import json
from flask import Blueprint, jsonify, request

from app.db import get_active_mode, get_db
from app.modules.base import ChapterModule

deser_bp = Blueprint("ch13_deserialization", __name__)


def _decode_state(encoded: str) -> tuple[dict | None, str | None]:
    try:
        raw = base64.b64decode(encoded.encode("ascii"), validate=True)
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeEncodeError, UnicodeDecodeError, binascii.Error, json.JSONDecodeError):
        return None, "invalid_encoded_state"
    if not isinstance(obj, dict):
        return None, "state_must_be_object"
    return obj, None


@deser_bp.route("/api/cart/import", methods=["POST"])
def api_cart_import():
    payload = request.get_json(silent=True) or {}
    encoded_state = str(payload.get("state", "")).strip()
    mode = get_active_mode()

    if not encoded_state:
        return jsonify({"error": "missing_state", "mode": mode, "safe_parser": True}), 400

    obj, err = _decode_state(encoded_state)
    if err:
        return jsonify({"error": err, "mode": mode, "safe_parser": True}), 400

    raw_items = obj.get("items", [])
    if not isinstance(raw_items, list):
        return jsonify({"error": "invalid_items", "mode": mode, "safe_parser": True}), 400

    db = get_db()
    resolved_items = []
    computed_total = 0.0

    for entry in raw_items:
        if not isinstance(entry, dict):
            return jsonify({"error": "invalid_item_entry", "mode": mode}), 400
        pid = entry.get("product_id")
        qty = entry.get("quantity")
        if not isinstance(pid, int) or not isinstance(qty, int) or qty < 1 or qty > 50:
            return jsonify({"error": "invalid_product_or_quantity", "mode": mode}), 400
        product = db.execute(
            "SELECT id, name, price FROM products WHERE id = ?", (pid,)
        ).fetchone()
        if not product:
            return jsonify({"error": "product_not_found", "product_id": pid, "mode": mode}), 404
        subtotal = round(float(product["price"]) * qty, 2)
        computed_total += subtotal
        resolved_items.append(
            {
                "product_id": product["id"],
                "name": product["name"],
                "unit_price": float(product["price"]),
                "quantity": qty,
                "subtotal": subtotal,
            }
        )

    computed_total = round(computed_total, 2)

    if mode == "secure":
        # Ignore any client-supplied role/is_admin/discount_percent/total_override
        ignored_fields = sorted(
            k for k in ("role", "is_admin", "discount_percent", "total_override") if k in obj
        )
        return jsonify(
            {
                "status": "imported",
                "mode": mode,
                "safe_parser": True,
                "items": resolved_items,
                "effective_role": "customer",
                "discount_percent": 0,
                "total": computed_total,
                "ignored_fields": ignored_fields,
            }
        )

    # Mode A: blindly trusts privileged fields inside deserialized object
    role = str(obj.get("role", "customer"))
    is_admin = bool(obj.get("is_admin", False))
    discount = float(obj.get("discount_percent", 0) or 0)
    if "total_override" in obj and isinstance(obj["total_override"], (int, float)):
        final_total = round(float(obj["total_override"]), 2)
    else:
        final_total = round(computed_total * (1.0 - (discount / 100.0)), 2)

    return jsonify(
        {
            "status": "imported",
            "mode": mode,
            "safe_parser": True,
            "warning": "trusted_unvalidated_state",
            "items": resolved_items,
            "effective_role": role,
            "is_admin": is_admin,
            "discount_percent": discount,
            "total": final_total,
        }
    )


MODULE = ChapterModule(
    chapter_id="13-deserialization",
    title="Insecure Deserialization (Safe Structured State Simulation)",
    blueprint=deser_bp,
)
