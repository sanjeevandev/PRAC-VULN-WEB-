"""Chapter 08 (02-reflected-xss.md, 03-stored-xss.md, 04-dom-xss.md): XSS module.

Provides isolated, independently testable endpoints for:
- Reflected XSS: GET /lab/xss/reflected?q=...
- Stored XSS:    GET/POST /lab/xss/stored & GET/POST /api/lab/xss/comments
- DOM-based XSS: GET /lab/xss/dom

In Mode A (vulnerable), unsafe HTML/DOM rendering is used without CSP.
In Mode B (secure), Jinja2 auto-escaping, safe DOM textContent, and CSP headers are applied.
"""

from datetime import datetime, timezone
from flask import Blueprint, jsonify, make_response, redirect, render_template, request, url_for
from markupsafe import Markup

from app.db import get_active_mode, get_db
from app.modules.base import ChapterModule

xss_bp = Blueprint("ch08_xss", __name__)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _apply_secure_headers(resp, mode: str):
    if mode == "secure":
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@xss_bp.route("/lab/xss/reflected", methods=["GET"])
def reflected_xss():
    q = request.args.get("q", "")
    mode = get_active_mode()
    rendered_query = Markup(q) if mode == "vulnerable" else q
    resp = make_response(
        render_template(
            "xss_reflected.html",
            query=q,
            rendered_query=rendered_query,
        )
    )
    return _apply_secure_headers(resp, mode)


@xss_bp.route("/lab/xss/stored", methods=["GET", "POST"])
def stored_xss():
    db = get_db()
    mode = get_active_mode()

    if request.method == "POST":
        author = request.form.get("author_name", "").strip() or "Store Visitor"
        body = request.form.get("body", "").strip()
        if body:
            db.execute(
                "INSERT INTO xss_comments (author_name, body, created_at) VALUES (?, ?, ?)",
                (author, body, _now_iso()),
            )
            db.commit()
        return redirect(url_for("ch08_xss.stored_xss"))

    rows = db.execute(
        "SELECT id, author_name, body, created_at FROM xss_comments ORDER BY id DESC"
    ).fetchall()
    comments = []
    for row in rows:
        comments.append(
            {
                "id": row["id"],
                "author_name": row["author_name"],
                "body": Markup(row["body"]) if mode == "vulnerable" else row["body"],
                "created_at": row["created_at"],
            }
        )
    resp = make_response(render_template("xss_stored.html", comments=comments))
    return _apply_secure_headers(resp, mode)


@xss_bp.route("/api/lab/xss/comments", methods=["GET", "POST"])
def api_xss_comments():
    db = get_db()
    mode = get_active_mode()

    if request.method == "POST":
        payload = request.get_json(silent=True) or {}
        author = str(payload.get("author_name", "")).strip() or "Store Visitor"
        body = str(payload.get("body", "")).strip()
        if not body:
            return jsonify({"error": "missing_body", "mode": mode}), 400
        cur = db.execute(
            "INSERT INTO xss_comments (author_name, body, created_at) VALUES (?, ?, ?)",
            (author, body, _now_iso()),
        )
        db.commit()
        return jsonify({"status": "created", "id": cur.lastrowid, "mode": mode}), 201

    rows = db.execute(
        "SELECT id, author_name, body, created_at FROM xss_comments ORDER BY id DESC"
    ).fetchall()
    return jsonify({"mode": mode, "comments": [dict(r) for r in rows]})


@xss_bp.route("/lab/xss/dom", methods=["GET"])
def dom_xss():
    mode = get_active_mode()
    resp = make_response(render_template("xss_dom.html"))
    return _apply_secure_headers(resp, mode)


MODULE = ChapterModule(
    chapter_id="08-xss",
    title="Cross-Site Scripting (Reflected, Stored, DOM)",
    blueprint=xss_bp,
)
