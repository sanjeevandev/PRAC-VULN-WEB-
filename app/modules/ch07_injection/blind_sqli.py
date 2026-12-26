"""Chapter 07 (03-blind-sql-injection.md): Blind SQL Injection module.

Demonstrates boolean-based and bounded time-based inference on the synthetic
orders table using SQLite without returning row contents or SQL error text.

- Mode A (vulnerable): Unparameterized SQL query returning only a boolean
  existence signal (exists: true/false) and allowing the bounded lab_sleep()
  SQLite helper (capped at 0.5s) to illustrate timing differences.
- Mode B (secure): Parameterized '?' query; no dynamic SQL evaluation.
"""

import sqlite3
import time
from flask import Blueprint, jsonify, render_template, request

from app.db import get_active_mode, get_db

blind_sqli_bp = Blueprint("ch07_blind_sqli", __name__)


def check_order_exists(order_ref: str, mode: str) -> tuple[bool, float]:
    """Return (exists, elapsed_ms) for a synthetic order reference lookup."""
    db = get_db()
    start = time.perf_counter()

    if mode == "secure":
        row = db.execute(
            "SELECT 1 FROM orders WHERE order_ref = ? LIMIT 1",
            (order_ref,),
        ).fetchone()
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return (row is not None), elapsed_ms

    # Mode A: string-formatted SQL query returning only boolean existence (blind)
    sql = f"SELECT 1 FROM orders WHERE order_ref = '{order_ref}' LIMIT 1"
    try:
        row = db.execute(sql).fetchone()
        exists = row is not None
    except sqlite3.Error:
        # Blind context: suppress raw SQL error messages
        exists = False

    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
    return exists, elapsed_ms


@blind_sqli_bp.route("/api/orders/status", methods=["GET"])
def api_order_status():
    ref = request.args.get("ref", "").strip()
    mode = get_active_mode()
    if not ref:
        return jsonify({"error": "missing_ref", "mode": mode}), 400

    exists, elapsed_ms = check_order_exists(ref, mode)
    return jsonify(
        {
            "mode": mode,
            "exists": exists,
            "message": "Order found in system." if exists else "Order reference not found.",
            "elapsed_ms": elapsed_ms,
        }
    )


@blind_sqli_bp.route("/orders/status", methods=["GET"])
def page_order_status():
    ref = request.args.get("ref", "").strip()
    mode = get_active_mode()
    exists = None
    elapsed_ms = None
    if ref:
        exists, elapsed_ms = check_order_exists(ref, mode)
    return render_template(
        "order_status.html",
        ref=ref,
        exists=exists,
        elapsed_ms=elapsed_ms,
    )
