"""Shared SQL query helpers comparing unparameterized (Mode A) and parameterized (Mode B) patterns."""

import sqlite3
from app.db import get_db


ALLOWED_CATEGORIES = ("Lighting", "Desk", "Audio", "Accessories", "Storage", "Stationery")


def search_products(query_text: str, mode: str) -> tuple[list[sqlite3.Row], str | None]:
    """Search products by name, category, or description."""
    db = get_db()
    if mode == "secure":
        pattern = f"%{query_text}%"
        rows = db.execute(
            "SELECT id, sku, name, category, price, stock, rating, short_desc, image_key "
            "FROM products WHERE name LIKE ? OR category LIKE ? OR short_desc LIKE ? "
            "ORDER BY name ASC",
            (pattern, pattern, pattern),
        ).fetchall()
        return rows, None

    # Mode A: string-formatted query for classroom comparison of SQL handling
    sql = (
        "SELECT id, sku, name, category, price, stock, rating, short_desc, image_key "
        f"FROM products WHERE name LIKE '%{query_text}%' "
        f"OR category LIKE '%{query_text}%' "
        f"OR short_desc LIKE '%{query_text}%' "
        "ORDER BY name ASC"
    )
    try:
        rows = db.execute(sql).fetchall()
        return rows, None
    except sqlite3.Error as exc:
        return [], str(exc)


def filter_products_by_category(category: str, mode: str) -> tuple[list[sqlite3.Row], str | None]:
    """List products optionally filtered by category."""
    db = get_db()
    if not category:
        rows = db.execute(
            "SELECT id, sku, name, category, price, stock, rating, short_desc, image_key "
            "FROM products ORDER BY featured DESC, name ASC"
        ).fetchall()
        return rows, None

    if mode == "secure":
        if category not in ALLOWED_CATEGORIES:
            return [], None
        rows = db.execute(
            "SELECT id, sku, name, category, price, stock, rating, short_desc, image_key "
            "FROM products WHERE category = ? ORDER BY name ASC",
            (category,),
        ).fetchall()
        return rows, None

    sql = (
        "SELECT id, sku, name, category, price, stock, rating, short_desc, image_key "
        f"FROM products WHERE category = '{category}' ORDER BY name ASC"
    )
    try:
        rows = db.execute(sql).fetchall()
        return rows, None
    except sqlite3.Error as exc:
        return [], str(exc)


def lookup_order_by_ref(order_ref: str, mode: str) -> tuple[list[sqlite3.Row], str | None]:
    """Look up order details by reference number."""
    db = get_db()
    if mode == "secure":
        rows = db.execute(
            "SELECT order_ref, total_amount, status, shipping_address, created_at "
            "FROM orders WHERE order_ref = ?",
            (order_ref,),
        ).fetchall()
        return rows, None

    sql = (
        "SELECT order_ref, total_amount, status, shipping_address, created_at "
        f"FROM orders WHERE order_ref = '{order_ref}'"
    )
    try:
        rows = db.execute(sql).fetchall()
        return rows, None
    except sqlite3.Error as exc:
        return [], str(exc)
